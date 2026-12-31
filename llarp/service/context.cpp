#include <llarp/util/alloc.h>
#include <llarp/service/context.hpp>

#include <llarp/config/config.hpp>
#include <llarp/handlers/null.hpp>
#include <llarp/handlers/tun.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/service/endpoint.hpp>
#include <stdexcept>

namespace llarp::service
{
  static auto logcat = log::Cat("service");
  namespace
  {
    struct CreatedEndpoint
    {
      service::Endpoint_ptr endpoint;
      std::shared_ptr<void> owner;
    };

    using EndpointConstructor = std::function<CreatedEndpoint(AbstractRouter*, service::Context*)>;
    using EndpointConstructors = std::map<std::string, EndpointConstructor>;

    static EndpointConstructors endpointConstructors = {
        {"tun",
         [](AbstractRouter* r, service::Context* c) {
           auto tun = handlers::TunEndpoint::Create(r, c);
           return CreatedEndpoint{.endpoint = tun->GetEndpoint(), .owner = tun};
         }},
        {"android",
         [](AbstractRouter* r, service::Context* c) {
           auto tun = handlers::TunEndpoint::Create(r, c);
           return CreatedEndpoint{.endpoint = tun->GetEndpoint(), .owner = tun};
         }},
        {"ios",
         [](AbstractRouter* r, service::Context* c) {
           auto tun = handlers::TunEndpoint::Create(r, c);
           return CreatedEndpoint{.endpoint = tun->GetEndpoint(), .owner = tun};
         }},
        {"null", [](AbstractRouter* r, service::Context* c) {
           return CreatedEndpoint{
               .endpoint = std::make_shared<handlers::NullEndpoint>(r, c), .owner = nullptr};
         }}};

  }  // namespace
  Context::Context(AbstractRouter* r) : m_Router(*r)
  {}

  Context::~Context() = default;

  bool
  Context::StopAll()
  {
    auto itr = m_Endpoints.begin();
    while (itr != m_Endpoints.end())
    {
      log::debug(logcat, "Stopping endpoint {}.", itr->first);
      auto& [ep, owner] = itr->second;
      ep->Stop();
      log::debug(logcat, "Endpoint {} stopped.", itr->first);
      owner.reset();
      m_Stopped.emplace_back(std::move(ep));
      itr = m_Endpoints.erase(itr);
    }
    return true;
  }

  void
  Context::ForEachService(
      std::function<bool(const std::string&, const std::shared_ptr<Endpoint>&)> visit) const
  {
    auto itr = m_Endpoints.begin();
    while (itr != m_Endpoints.end())
    {
      if (visit(itr->first, itr->second.first))
        ++itr;
      else
        return;
    }
  }

  runtime::Task<void>
  Context::Pump()
  {
    auto now = time_now_ms();
    std::vector<Endpoint_ptr> eps;
    eps.reserve(m_Endpoints.size());
    for (auto& [name, entry] : m_Endpoints)
      eps.push_back(entry.first);
    for (auto& endpoint : eps)
      co_await endpoint->Pump(now);
  }

  void
  Context::TriggerPump()
  {
    for (auto& [name, entry] : m_Endpoints)
    {
      if (entry.first)
        entry.first->TriggerPump();
    }
  }

  bool
  Context::RemoveEndpoint(const std::string& name)
  {
    auto itr = m_Endpoints.find(name);
    if (itr == m_Endpoints.end())
      return false;
    auto [ep, owner] = std::move(itr->second);
    m_Endpoints.erase(itr);
    ep->Stop();
    owner.reset();
    m_Stopped.emplace_back(std::move(ep));
    return true;
  }

  runtime::Task<void>
  Context::Tick(llarp_time_t now)
  {
    // erase stopped endpoints that are done
    {
      auto itr = m_Stopped.begin();
      while (itr != m_Stopped.end())
      {
        if ((*itr)->ShouldRemove())
          itr = m_Stopped.erase(itr);
        else
          ++itr;
      }
    }
    // tick active endpoints
    std::vector<Endpoint_ptr> eps;
    eps.reserve(m_Endpoints.size());
    for (const auto& item : m_Endpoints)
      eps.push_back(item.second.first);
    for (auto& ep : eps)
      co_await ep->Tick(now);
  }

  bool
  Context::hasEndpoints()
  {
    return m_Endpoints.size() ? true : false;
  }

  static const char*
  DefaultEndpointType()
  {
#ifdef ANDROID
    return "android";
#else
    return "tun";
#endif
  }

  bool
  Context::StartAll()
  {
    auto itr = m_Endpoints.begin();
    while (itr != m_Endpoints.end())
    {
      if (!itr->second.first->Start())
      {
        log::error(logcat, "{} failed to start", itr->first);
        return false;
      }
      log::info(logcat, "{} started", itr->first);
      ++itr;
    }
    return true;
  }

  Endpoint_ptr
  Context::GetEndpointByName(const std::string& name) const
  {
    auto itr = m_Endpoints.find(name);
    if (itr != m_Endpoints.end())
      return itr->second.first;
    return nullptr;
  }

  void
  Context::InjectEndpoint(std::string name, std::shared_ptr<Endpoint> ep)
  {
    ep->LoadKeyFile();
    if (ep->Start())
    {
      m_Endpoints.emplace(std::move(name), std::pair{std::move(ep), std::shared_ptr<void>{}});
    }
  }

  void
  Context::AddEndpoint(const Config& conf, bool autostart)
  {
    constexpr auto endpointName = "default";

    if (m_Endpoints.find(endpointName) != m_Endpoints.end())
      throw std::invalid_argument("service::Context only supports one endpoint now");

    const auto& endpointType = conf.network.m_endpointType;
    // use factory to create endpoint
    const auto itr = endpointConstructors.find(endpointType);
    if (itr == endpointConstructors.end())
      throw std::invalid_argument{fmt::format("Endpoint type {} does not exist", endpointType)};

    auto created = itr->second(&m_Router, this);
    auto service = std::move(created.endpoint);
    if (not service)
      throw std::runtime_error{
          fmt::format("Failed to construct endpoint of type {}", endpointType)};

    // pass conf to service
    service->Configure(conf.network, conf.dns);

    if (not service->LoadKeyFile())
      throw std::runtime_error("Endpoint's keyfile could not be loaded");

    // autostart if requested
    if (autostart)
    {
      if (service->Start())
        log::info(logcat, "autostarting hidden service endpoint {}", service->Name());
      else
        throw std::runtime_error("failed to start hidden service endpoint");
    }

    m_Endpoints.emplace(endpointName, std::pair{std::move(service), std::move(created.owner)});
  }

  Endpoint_ptr
  Context::GetDefault() const
  {
    return GetEndpointByName("default");
  }
}  // namespace llarp::service
