#include <llarp/util/alloc.h>
#include <llarp/bootstrap.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/file.hpp>
#include <llarp/util/fs.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/wire_type_helper.hpp>

namespace llarp
{
  void
  BootstrapList::Clear()
  {
    WireTypeHelpers::Clear(*this);
  }

  template <>
  void
  BootstrapList::AddFromFile(const fs::path& fpath)
  {
    bool isListFile = false;
    {
      std::ifstream inf(fpath.c_str(), std::ios::binary);
      if (inf.is_open())
      {
        const char ch = inf.get();
        isListFile = ch == 'l';
      }
    }
    if (isListFile)
    {
      try
      {
        const std::string data = util::slurp_file(fpath);
        auto buf =
            std::span<const byte_t>{reinterpret_cast<const byte_t*>(data.data()), data.size()};
        BootstrapList loaded;
        serialize::Decode(buf, loaded);
        insert(loaded.begin(), loaded.end());
      }
      catch (const std::exception& e)
      {
        throw std::runtime_error{
            fmt::format("failed to read bootstrap list file '{}': {}", fpath, e.what())};
      }
    }
    else
    {
      RouterContact rc;
      if (not rc.Read(fpath))
      {
        throw std::runtime_error{
            fmt::format("failed to decode bootstrap RC, file='{}', rc={}", fpath, rc)};
      }
      this->insert(rc);
    }
  }
}  // namespace llarp
