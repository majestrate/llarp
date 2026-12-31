#pragma once

#include <memory>

namespace llarp
{
  struct AbstractRouter;
}  // namespace llarp

namespace llarp::service
{
  struct Context;
  struct Endpoint;
}  // namespace llarp::service

namespace llarp::handlers
{
  struct TunEndpoint;
}  // namespace llarp::handlers

namespace llarp::handlers::tun
{
  /// Creates a service::Endpoint that forwards lifecycle and frontend hooks to `tun`
  /// via a non-owning weak_ptr so TunEndpoint can own the returned Endpoint without cycles.
  std::shared_ptr<service::Endpoint>
  MakeServiceEndpoint(
      AbstractRouter* router, service::Context* parent, std::weak_ptr<TunEndpoint> tun);

}  // namespace llarp::handlers::tun
