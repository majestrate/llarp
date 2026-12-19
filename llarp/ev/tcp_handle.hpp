#pragma once

#include <llarp/net/sock_addr.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/buffer.hpp>

#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace llarp
{

  class TCPConnectionPool;
  class TCPAcceptor;

  class TCPConnection : public std::enable_shared_from_this<TCPConnection>
  {
   public:
    using RecvResult = std::pair<std::optional<OwnedBuffer>, std::error_code>;

    virtual ~TCPConnection() = default;

    virtual runtime::Task<std::error_code>
    Send(std::span<const byte_t> buffer) = 0;

    virtual runtime::AsyncGenerator<RecvResult>
    RecvAll() = 0;

    virtual runtime::Task<void>
    Close() = 0;

    virtual SockAddr
    LocalAddr() const = 0;

    virtual SockAddr
    RemoteAddr() const = 0;

    virtual int
    Bind(SockAddr laddr) = 0;

    virtual bool
    Start() = 0;

   protected:
    TCPConnectionPool& m_Pool;

    explicit TCPConnection(TCPConnectionPool& pool);

    // untrack from connection pool.
    void
    Untrack();
  };

  class TCPConnectionPool
  {
   public:
    friend class TCPConnection;
    friend class TCPAcceptor;

    using ConnectResult = std::pair<std::shared_ptr<TCPConnection>, std::error_code>;

    virtual ~TCPConnectionPool() = default;

    virtual runtime::Task<ConnectResult>
    Connect(SockAddr remote_addr, std::optional<SockAddr> local_addr = std::nullopt) = 0;

    virtual std::shared_ptr<TCPAcceptor>
    CreateAcceptor() = 0;

    virtual void
    CloseAll() = 0;

   protected:
    // maps local addr to connection
    std::unordered_map<SockAddr, std::shared_ptr<TCPConnection>> m_Connections;

    virtual std::shared_ptr<TCPConnection>
    MakeConnection(std::optional<SockAddr> local_addr) = 0;

    void
    RemoveConn(std::shared_ptr<TCPConnection> conn);

    void
    RemoveConn(std::shared_ptr<TCPAcceptor> acceptor);
  };

  class TCPAcceptor : public std::enable_shared_from_this<TCPAcceptor>
  {
   public:
    using AcceptResult = TCPConnectionPool::ConnectResult;

    virtual ~TCPAcceptor() = default;

    virtual bool
    Bind(SockAddr addr) = 0;

    virtual runtime::Task<AcceptResult>
    Accept() = 0;

    /// get locally bound address, nullopt if not currently bound yet.
    virtual std::optional<SockAddr>
    LocalAddr() const = 0;

    /// close this acceptor.
    virtual void
    Close() = 0;

   protected:
    TCPConnectionPool& m_Pool;

    explicit TCPAcceptor(TCPConnectionPool& pool);

    std::shared_ptr<TCPConnection>
    MakeConn();

    void
    Untrack();
  };

}  // namespace llarp
