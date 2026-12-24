#include <llarp/util/alloc.h>
#include <llarp/path/ihophandler.hpp>

namespace llarp::path
{
  void
  IHopHandler::DecayFilters(llarp_time_t)
  {}

  void
  IHopHandler::DecayDownstreamFilter(llarp_time_t)
  {}

  uint64_t
  IHopHandler::NextSeqNo()
  {
    return m_SequenceNum.fetch_add(1, std::memory_order_relaxed);
  }
}  // namespace llarp::path
