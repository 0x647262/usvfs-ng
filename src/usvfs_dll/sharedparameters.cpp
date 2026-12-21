#include <logging.h>
#include <sharedparameters.h>
#include <usvfsparametersprivate.h>

#include <mutex>
#include <string_view>
#include <unordered_map>

namespace usvfs
{

namespace detail
{

  namespace
  {
    std::wstring makeParamsMutexName(std::string_view instanceName)
    {
      std::wstring name = L"Local\\usvfs_params_mutex_";
      name.reserve(name.size() + instanceName.size());
      for (unsigned char ch : instanceName) {
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.') {
          name.push_back(static_cast<wchar_t>(ch));
        } else {
          name.push_back(L'_');
        }
      }
      return name;
    }

    HANDLE getOrCreateParamsMutex(std::string_view instanceName) noexcept
    {
      // Intentionally leaked heap singletons avoid static destruction-order UB
      // during DLL_PROCESS_DETACH.
      static auto* cacheLock = new std::mutex();
      static auto* cache     = new std::unordered_map<std::string, HANDLE>();

      try {
        const std::string key(instanceName);
        std::lock_guard<std::mutex> guard(*cacheLock);
        auto it = cache->find(key);
        if (it != cache->end()) {
          return it->second;
        }

        const std::wstring mutexName = makeParamsMutexName(instanceName);
        HANDLE hMutex = ::CreateMutexW(nullptr, FALSE, mutexName.c_str());
        if (hMutex != nullptr) {
          cache->emplace(key, hMutex);
        }
        return hMutex;
      } catch (...) {
        return nullptr;
      }
    }
  }  // namespace

  // Crash-safe cross-process mutex guard replacing
  // boost::interprocess::interprocess_mutex while preserving SharedParameters binary
  // layout (m_mutex remains reserved bytes).
  class ParamsMutexLock
  {
  public:
    explicit ParamsMutexLock(std::string_view instanceName) noexcept
        : m_Handle(getOrCreateParamsMutex(instanceName))
    {
      if (m_Handle != nullptr) {
        const DWORD res = ::WaitForSingleObject(m_Handle, INFINITE);
        m_Owned         = (res == WAIT_OBJECT_0 || res == WAIT_ABANDONED);
      }
    }

    ~ParamsMutexLock() noexcept
    {
      if (m_Owned && m_Handle != nullptr) {
        ::ReleaseMutex(m_Handle);
      }
    }

    ParamsMutexLock(const ParamsMutexLock&)            = delete;
    ParamsMutexLock& operator=(const ParamsMutexLock&) = delete;

  private:
    HANDLE m_Handle{nullptr};
    bool m_Owned{false};
  };

  // Exported internally for HookContext::retrieveParameters() to synchronize
  // find/construct.
  HANDLE getSharedParametersMutex(std::string_view instanceName) noexcept
  {
    return getOrCreateParamsMutex(instanceName);
  }

}  // namespace detail

ForcedLibrary::ForcedLibrary(const std::string& process, const std::string& path,
                             const shared::VoidAllocatorT& alloc)
    : m_processName(process.begin(), process.end(), alloc),
      m_libraryPath(path.begin(), path.end(), alloc)
{}

std::string ForcedLibrary::processName() const
{
  return {m_processName.begin(), m_processName.end()};
}

std::string ForcedLibrary::libraryPath() const
{
  return {m_libraryPath.begin(), m_libraryPath.end()};
}

SharedParameters::SharedParameters(const usvfsParameters& reference,
                                   const shared::VoidAllocatorT& allocator)
    : m_instanceName(reference.instanceName, allocator),
      m_currentSHMName(reference.currentSHMName, allocator),
      m_currentInverseSHMName(reference.currentInverseSHMName, allocator),
      m_debugMode(reference.debugMode), m_logLevel(reference.logLevel),
      m_crashDumpsType(reference.crashDumpsType),
      m_crashDumpsPath(reference.crashDumpsPath, allocator),
      m_delayProcess(reference.delayProcessMs), m_userCount(1),
      m_processBlacklist(allocator), m_processList(allocator),
      m_fileSuffixSkipList(allocator), m_directorySkipList(allocator),
      m_forcedLibraries(allocator)
{}

usvfsParameters SharedParameters::makeLocal() const
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());

  return usvfsParameters(m_instanceName.c_str(), m_currentSHMName.c_str(),
                         m_currentInverseSHMName.c_str(), m_debugMode, m_logLevel,
                         m_crashDumpsType, m_crashDumpsPath.c_str(),
                         m_delayProcess.count());
}

std::string SharedParameters::instanceName() const
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return {m_instanceName.begin(), m_instanceName.end()};
}

std::string SharedParameters::currentSHMName() const
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return {m_currentSHMName.begin(), m_currentSHMName.end()};
}

std::string SharedParameters::currentInverseSHMName() const
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return {m_currentInverseSHMName.begin(), m_currentInverseSHMName.end()};
}

void SharedParameters::setSHMNames(const std::string& current,
                                   const std::string& inverse)
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());

  m_currentSHMName.assign(current.begin(), current.end());
  m_currentInverseSHMName.assign(inverse.begin(), inverse.end());
}

void SharedParameters::setDebugParameters(LogLevel level, CrashDumpsType dumpType,
                                          const std::string& dumpPath,
                                          std::chrono::milliseconds delayProcess)
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());

  m_logLevel       = level;
  m_crashDumpsType = dumpType;
  m_crashDumpsPath.assign(dumpPath.begin(), dumpPath.end());
  m_delayProcess = delayProcess;
}

std::size_t SharedParameters::userConnected()
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return ++m_userCount;
}

std::size_t SharedParameters::userDisconnected()
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return --m_userCount;
}

std::size_t SharedParameters::userCount()
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return m_userCount;
}

std::size_t SharedParameters::registeredProcessCount() const
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return m_processList.size();
}

std::vector<DWORD> SharedParameters::registeredProcesses() const
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return {m_processList.begin(), m_processList.end()};
}

void SharedParameters::registerProcess(DWORD pid)
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  m_processList.insert(pid);
}

void SharedParameters::unregisterProcess(DWORD pid)
{
  {
    detail::ParamsMutexLock lock(m_instanceName.c_str());

    auto itor = m_processList.find(pid);

    if (itor != m_processList.end()) {
      m_processList.erase(itor);
      return;
    }
  }

  spdlog::get("usvfs")->error("cannot unregister process {}, not in list", pid);
}

void SharedParameters::blacklistExecutable(const std::string& name)
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());

  m_processBlacklist.insert(
      shared::StringT(name.begin(), name.end(), m_processBlacklist.get_allocator()));
}

void SharedParameters::clearExecutableBlacklist()
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  m_processBlacklist.clear();
}

bool SharedParameters::executableBlacklisted(const std::string& appName,
                                             const std::string& cmdLine) const
{
  bool blacklisted = false;
  std::string log;

  {
    detail::ParamsMutexLock lock(m_instanceName.c_str());

    for (const shared::StringT& sitem : m_processBlacklist) {
      const auto item = "\\" + std::string(sitem.begin(), sitem.end());

      if (!appName.empty()) {
        if (boost::algorithm::iends_with(appName, item)) {
          blacklisted = true;
          log         = std::format("application {} is blacklisted", appName);
          break;
        }
      }

      if (!cmdLine.empty()) {
        if (boost::algorithm::icontains(cmdLine, item)) {
          blacklisted = true;
          log         = std::format("command line {} is blacklisted", cmdLine);
          break;
        }
      }
    }
  }

  if (blacklisted) {
    spdlog::get("usvfs")->info(log);
    return true;
  }

  return false;
}

void SharedParameters::addSkipFileSuffix(const std::string& fileSuffix)
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());

  m_fileSuffixSkipList.insert(shared::StringT(fileSuffix.begin(), fileSuffix.end(),
                                              m_fileSuffixSkipList.get_allocator()));
}

void SharedParameters::clearSkipFileSuffixes()
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  m_fileSuffixSkipList.clear();
}

std::vector<std::string> SharedParameters::skipFileSuffixes() const
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return {m_fileSuffixSkipList.begin(), m_fileSuffixSkipList.end()};
}

void SharedParameters::addSkipDirectory(const std::string& directory)
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());

  m_directorySkipList.insert(shared::StringT(directory.begin(), directory.end(),
                                             m_directorySkipList.get_allocator()));
}

void SharedParameters::clearSkipDirectories()
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  m_directorySkipList.clear();
}

std::vector<std::string> SharedParameters::skipDirectories() const
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  return {m_directorySkipList.begin(), m_directorySkipList.end()};
}

void SharedParameters::addForcedLibrary(const std::string& processName,
                                        const std::string& libraryPath)
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());

  m_forcedLibraries.push_front(
      ForcedLibrary(processName, libraryPath, m_forcedLibraries.get_allocator()));
}

std::vector<std::string>
SharedParameters::forcedLibraries(const std::string& processName)
{
  std::vector<std::string> v;

  {
    detail::ParamsMutexLock lock(m_instanceName.c_str());

    for (const auto& lib : m_forcedLibraries) {
      if (boost::algorithm::iequals(processName, lib.processName())) {
        v.push_back(lib.libraryPath());
      }
    }
  }

  return v;
}

void SharedParameters::clearForcedLibraries()
{
  detail::ParamsMutexLock lock(m_instanceName.c_str());
  m_forcedLibraries.clear();
}

}  // namespace usvfs
