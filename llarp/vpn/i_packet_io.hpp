#pragma once
#include <llarp/vpn/i_packet_sink.hpp>
#include <llarp/net/ip_packet.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/types.hpp>

#include <coroutine>
#include <memory>
#include <mutex>
#include <vector>

namespace llarp::vpn
{
  class I_Packet_IO : public IPacketSink
  {
    std::mutex m_StopMutex;
    bool m_Stopped{false};
    std::vector<std::coroutine_handle<>> m_StopWaiters;

   public:
    ~I_Packet_IO() override;

    /// start any platform specific operations before running
    virtual void
    Start() {};

    /// stop operation and tear down anything that Start() set up.
    virtual void
    Stop();

    /// suspend until Stop() is called (or the interface is destroyed)
    runtime::Task<void>
    WaitStop();

    /// suspend until Stop() is called without holding a strong reference across suspension
    static runtime::Task<void>
    WaitStop(std::weak_ptr<I_Packet_IO> weak_io);

    /// read next ip packet, return an empty packet if there are none ready.
    virtual net::IPPacket
    ReadNextPacket() = 0;

    /// write a packet to the interface
    /// returns false if we dropped it
    virtual bool
    WritePacket(net::IPPacket pkt) = 0;

    runtime::Task<bool>
    WritePackets(std::span<const std::span<const byte_t>> packets) override
    {
      bool ok = true;
      for (const auto& buf : packets)
      {
        net::IPPacket pkt;
        if (not pkt.Load(buf) or not WritePacket(std::move(pkt)))
          ok = false;
      }
      co_return ok;
    }

    /// get pollable fd for reading
    virtual int
    PollFD() const = 0;
  };

}  // namespace llarp::vpn
