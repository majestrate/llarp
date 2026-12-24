#include <llarp/util/service_manager.hpp>

namespace llarp::sys
{
  void
  I_SystemLayerManager::disable()
  {
    m_disable = true;
  }

  void
  I_SystemLayerManager::give_context(llarp::Context* ctx)
  {
    m_Context = ctx;
  }

  void
  I_SystemLayerManager::report_periodic_stats()
  {}

  void
  I_SystemLayerManager::starting()
  {
    if (m_disable)
      return;
    we_changed_our_state(ServiceState::Starting);
  }

  void
  I_SystemLayerManager::ready()
  {
    if (m_disable)
      return;
    we_changed_our_state(ServiceState::Running);
  }

  void
  I_SystemLayerManager::stopping()
  {
    if (m_disable)
      return;
    we_changed_our_state(ServiceState::Stopping);
  }

  void
  I_SystemLayerManager::stopped()
  {
    if (m_disable)
      return;
    we_changed_our_state(ServiceState::Stopped);
  }

  void
  I_SystemLayerManager::failed()
  {
    if (m_disable)
      return;
    we_changed_our_state(ServiceState::Failed);
  }

  void
  NOP_SystemLayerHandler::we_changed_our_state(ServiceState)
  {}

  void
  NOP_SystemLayerHandler::report_changed_state()
  {}

  void
  NOP_SystemLayerHandler::system_changed_our_state(ServiceState)
  {}
}  // namespace llarp::sys
