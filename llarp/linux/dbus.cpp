#ifdef WITH_SYSTEMD
#include <llarp/util/alloc.h>
#include <llarp/linux/dbus.hpp>

namespace llarp::linux
{
  system_bus_exception::system_bus_exception(int err)
      : std::runtime_error{"cannot connect to system bus: " + std::string{strerror(-err)}}
  {}

  dbus_call_exception::dbus_call_exception(std::string meth, int err)
      : std::runtime_error{
            "failed to call dbus function '" + meth + "': " + std::string{strerror(-err)}}
  {}

  DBUS::DBUS(std::string _interface, std::string _instance, std::string _call)
      : m_interface{std::move(_interface)}
      , m_instance{std::move(_instance)}
      , m_call{std::move(_call)}
  {
    sd_bus* bus{nullptr};
    if (auto err = sd_bus_open_system(&bus); err < 0)
      throw system_bus_exception{err};
    m_ptr.reset(bus);
  }

  void
  DBUS::sd_bus_deleter::operator()(sd_bus* ptr) const
  {
    sd_bus_unref(ptr);
  }
}  // namespace llarp::linux
#endif
