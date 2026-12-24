#include <llarp/service/endpoint_types.hpp>

namespace llarp::service
{
  void
  OverheadStats::Clear()
  {
    overhead = 0;
    total = 0;
  }

  void
  OverheadStats::RecordOverhead(size_t oh, size_t tot)
  {
    overhead += oh;
    total += tot;
  }
}  // namespace llarp::service
