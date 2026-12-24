#include <llarp/encoding/bt_value.hpp>

namespace llarp
{
  bt_value::bt_value(const char* s) : bt_value{std::string_view{s}}
  {}
}  // namespace llarp
