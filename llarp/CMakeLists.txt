include(Version)

target_sources(llarp-cryptography PRIVATE
  crypto/crypto_libsodium.cpp
  crypto/crypto.cpp
  crypto/encrypted_frame.cpp
)

add_library(llarp-encoding
  STATIC
  encoding/base32z.cpp
  encoding/bt_producer.cpp
  encoding/bt_serialize.cpp
  encoding/bt_value.cpp
  encoding/bt_value_producer.cpp
  encoding/hex.cpp
)

add_library(llarp-types
  STATIC
  crypto/types.cpp
  dht/key.cpp
  path/path_types.cpp
  router_id.cpp
  router_version.cpp
  util/aligned.cpp
)

add_library(llarp-util
  STATIC
  constants/files.cpp
  util/alloc.cpp
  ${CMAKE_CURRENT_BINARY_DIR}/constants/version.cpp
  util/buffer.cpp
  util/fd.cpp
  util/file.cpp
  util/geoip.cpp
  util/logging.cpp
  util/logging/buffer.cpp
  util/ioctl.cpp
  util/codel.cpp
  util/non_blocking.cpp
  util/replay_filter.cpp
  util/rotating_bloom_filter.cpp
  util/service_manager.cpp
  util/splitmix64.cpp
  util/str.cpp
  util/thread/barrier.cpp
  util/thread/queue.cpp
  util/thread/queue_manager.cpp
  util/thread/threading.cpp
  util/time.cpp
  runtime/actor.cpp
  runtime/completion_promise.cpp
)


string(REGEX REPLACE "([\\\"])" "\\\\\\1" path_escaped "${PROJECT_SOURCE_DIR}")
message(STATUS "Stripping source root ${PROJECT_SOURCE_DIR} (${path_escaped}) from log paths")
target_compile_definitions(llarp-util PUBLIC
  LOGGING_SOURCE_ROOT="${path_escaped}"
)
add_dependencies(llarp-util genversion)
target_link_libraries(llarp-util PRIVATE GeoIP)

# llarp-platform holds all platform specific code
add_library(llarp-platform
  STATIC
  # for networking
  ev/ev.cpp
  ev/udp_handle.cpp
  net/bogon_ranges.cpp
  net/interface_info.cpp
  net/ip.cpp
  net/ip_packet.cpp
  net/ip_range.cpp
  net/net_bits.cpp
  net/net_int.cpp
  net/sock_addr.cpp
  vpn/common.cpp
  vpn/packet_router.cpp
  vpn/egres_packet_router.cpp
  vpn/platform.cpp
  vpn/i_packet_io.cpp
)

if (ANDROID)
  target_sources(llarp-platform PRIVATE android/ifaddrs.c)
endif()

if(WITH_IOURING)
  target_sources(llarp-platform PRIVATE ev/io_uring.cpp)
  target_compile_definitions(llarp-platform PRIVATE -DUSE_IO_URING)
  target_link_libraries(llarp-platform PUBLIC uring)
else()
  target_sources(llarp-platform PRIVATE ev/libuv.cpp)
  target_link_libraries(llarp-platform PUBLIC uvw)
endif()

if(CMAKE_SYSTEM_NAME MATCHES "Linux")
  target_sources(llarp-platform PRIVATE linux/dbus.cpp vpn/linux.cpp)
  if(WITH_SYSTEMD AND (NOT STATIC_LINK))
    target_sources(llarp-platform PRIVATE linux/sd_service_manager.cpp)
  else()
    target_sources(llarp-platform PRIVATE util/nop_service_manager.cpp)
  endif()
else()
  target_sources(llarp-platform PRIVATE util/nop_service_manager.cpp)
endif()

target_sources(llarp-platform PRIVATE net/posix.cpp)

# llarp-dns is the dns parsing and hooking library that we use to
# parse modify and reconstitute dns wire proto, dns queries and RR
# should have no concept of dns caching, this is left as an implementation
# detail of dns resolvers (LATER: make separate lib for dns resolvers)
add_library(llarp-dns
  STATIC
  dns/message.cpp
  dns/name.cpp
  dns/platform.cpp
  dns/question.cpp
  dns/rr.cpp
  dns/serialize.cpp
  dns/server.cpp
  dns/srv_data.cpp)

# platform specific bits and bobs for setting dns
add_library(llarp-dns-platform INTERFACE)
if(WITH_SYSTEMD AND (NOT STATIC_LINK))
  add_library(llarp-dns-systemd STATIC dns/nm_platform.cpp dns/sd_platform.cpp)
  target_link_libraries(llarp-dns-platform INTERFACE llarp-dns-systemd)
endif()
if(APPLE)
  add_library(llarp-dns-apple STATIC dns/apple_platform.cpp)
  target_link_libraries(llarp-dns-platform INTERFACE llarp-dns-apple)
endif()

# llarp-nodedb holds all types and logic for storing parsing and constructing
# nodedb data published to the network and versions of it stored locally
add_library(llarp-nodedb
  STATIC
  bootstrap.cpp
  dht/kademlia.cpp
  net/address_info.cpp
  net/exit_info.cpp
  net/traffic_policy.cpp
  nodedb.cpp
  profiling.cpp
  router_contact.cpp
)

set(BOOTSTRAP_FALLBACKS)
foreach(bs IN ITEMS MAINNET TESTNET)
  if(BOOTSTRAP_FALLBACK_${bs})
    message(STATUS "Building with ${bs} fallback boostrap path \"${BOOTSTRAP_FALLBACK_${bs}}\"")
    file(READ "${BOOTSTRAP_FALLBACK_${bs}}" bs_data HEX)
    if(bs STREQUAL TESTNET)
      set(network "gamma")
    elseif(bs STREQUAL MAINNET)
      set(network "lokinet")
    else()
      string(TOLOWER "${bs}" network)
    endif()
    string(REGEX REPLACE "([0-9a-f][0-9a-f])" "\\\\x\\1" bs_data "${bs_data}")
    set(BOOTSTRAP_FALLBACKS "${BOOTSTRAP_FALLBACKS}{\"${network}\"s, \"${bs_data}\"sv},\n")
  endif()
endforeach()
configure_file("bootstrap-fallbacks.cpp.in" "${CMAKE_CURRENT_BINARY_DIR}/bootstrap-fallbacks.cpp" @ONLY)
target_sources(llarp-nodedb PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/bootstrap-fallbacks.cpp")


# llarp-config is for all configuration types and parsers
add_library(llarp-config
  STATIC
  config/config.cpp
  config/definition.cpp
  config/ini.cpp
  config/key_manager.cpp)

# llarp-consensus is for deriving and tracking network consensus state for both service nodes and clients
add_library(llarp-consensus
  STATIC
  consensus/reachability_testing.cpp
)

# llarp-dht holds all logic related to interacting with and participating in the DHT hashring
add_library(llarp-dht
  STATIC
  dht/bucket.cpp
  dht/context.cpp
  dht/dht.cpp
  dht/explorenetworkjob.cpp
  dht/hopstatslookup.cpp
  dht/relayedtaglookup.cpp
  dht/relayedrouterlookup.cpp
  dht/relayedserviceaddresslookup.cpp
  dht/message.cpp
  dht/messages/findintro.cpp
  dht/messages/findrouter.cpp
  dht/messages/findhopstats.cpp
  dht/messages/gotintro.cpp
  dht/messages/gotrouter.cpp
  dht/messages/gothopstats.cpp
  dht/messages/pubintro.cpp
  dht/messages/findname.cpp
  dht/messages/gotname.cpp
  dht/node.cpp
  dht/txowner.cpp
  dht/publishservicejob.cpp
  dht/recursiverouterlookup.cpp
  dht/serviceaddresslookup.cpp
  dht/taglookup.cpp
)

# llarp-layer-onion is the "dumb" onion routing layer with builds manages and does i/o
# with onion paths. onion paths anonymize routing layer pdu.
add_library(llarp-layer-onion
  STATIC
  path/ihophandler.cpp
  path/path_context.cpp
  path/path.cpp
  path/path_health_tracker.cpp
  path/pathbuilder.cpp
  path/pathset.cpp
  path/transit_hop.cpp
  messages/relay.cpp
  messages/relay_commit.cpp
  messages/relay_status.cpp
)

# llarp-layer-wire is a layer 1 analog which splits up
# layer 2 frames into layer 1 symbols which in the case of iwp are encrypted udp/ip packets
add_library(llarp-layer-wire
  STATIC
  iwp/hasher.cpp
  iwp/iwp.cpp
  iwp/linklayer.cpp
  iwp/message_buffer.cpp
  iwp/session.cpp
  iwp/worker.cpp
)

# llarp-layer-link is for our layer 2 analog which splits up layer 2 frames into
# a series of layer 1 symbols which are then transmitted between lokinet instances
add_library(llarp-layer-link
  STATIC
  link/factory.cpp
  link/i_link_manager.cpp
  link/link_manager.cpp
  link/session.cpp
  link/server.cpp
  messages/dht_immediate.cpp
  messages/discard.cpp
  messages/link_intro.cpp
  messages/link_message.cpp
  messages/link_message_parser.cpp
)

# llarp-context holds the contextualized god objects for a lokinet instance
# it is what any main function would link to in practice but it is hidden behind an interface library (llarp-amalgum)
add_library(llarp-context
  STATIC
  context.cpp
  router/i_outbound_message_handler.cpp
  router/outbound_message_handler.cpp
  router/connect_reachability_tracker.cpp
  router/outbound_session_maker.cpp
  router/rc_lookup_handler.cpp
  router/rc_gossiper.cpp
  router/router.cpp
  router/route_poker.cpp
)

# llarp-layer-routing holds logic related to the routing layer
# routing layer is anonymized over the onion layer
add_library(llarp-layer-routing
  STATIC
  routing/dht_message.cpp
  routing/message_parser.cpp
  routing/path_confirm_message.cpp
  routing/path_latency_message.cpp
  routing/path_transfer_message.cpp
  routing/transfer_traffic_message.cpp
  routing/message.cpp
)

# flow layer (formerly llarp-service-deprecated-kitchensink)
add_library(llarp-layer-flow
  STATIC
  endpoint_base.cpp
  service/address.cpp
  service/async_key_exchange.cpp
  service/auth.cpp
  service/convotag.cpp
  service/context.cpp
  service/endpoint_auth.cpp
  service/endpoint_crypto.cpp
  service/endpoint_exit.cpp
  service/endpoint_intro_lookup.cpp
  service/endpoint_introset.cpp
  service/endpoint_lns.cpp
  service/endpoint_path_builder.cpp
  service/endpoint_router_lookup.cpp
  service/endpoint_rx.cpp
  service/endpoint_sessions.cpp
  service/endpoint_tx.cpp
  service/endpoint_types.cpp
  service/endpoint_util.cpp
  service/endpoint.cpp
  service/hidden_service_address_lookup.cpp
  service/identity.cpp
  service/info.cpp
  service/intro_set.cpp
  service/intro.cpp
  service/lns_tracker.cpp
  service/lookup.cpp
  service/name.cpp
  service/outbound_context.cpp
  service/outbound_handshake.cpp
  service/outbound_intro_lookup.cpp
  service/outbound_intro_selector.cpp
  service/outbound_path_builder.cpp
  service/outbound_rx.cpp
  service/outbound_tx.cpp
  service/pendingbuffer.cpp
  service/protocol.cpp
  service/router_lookup_job.cpp
  service/session.cpp
  service/tag.cpp
)

add_library(llarp-serialize
  STATIC
  serialize/crypto.cpp
  serialize/dht.cpp
  serialize/dns.cpp
  serialize/link.cpp
  serialize/net.cpp
  serialize/rc.cpp
  serialize/routing.cpp
  serialize/service.cpp
)

add_library(llarp-layer-platform
  STATIC
  exit/context.cpp
  exit/endpoint.cpp
  exit/exit_messages.cpp
  exit/policy.cpp
  exit/session.cpp
  handlers/exit.cpp
  handlers/null.cpp
  handlers/tun.cpp
  handlers/tun_addr_map.cpp
  handlers/tun_dns.cpp
  handlers/tun_exit.cpp
  handlers/tun_netif.cpp
  handlers/tun_rx.cpp
  handlers/tun_service_adapter.cpp
  handlers/tun_tx.cpp
)


# interface library for setting commone includes, linkage and flags.
add_library(llarp-base INTERFACE)
target_include_directories(llarp-base
  INTERFACE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/include
)
target_link_libraries(llarp-base INTERFACE spdlog::spdlog fmt::fmt llarp-cryptography)

# interface libraries for internal linkage
add_library(llarp-layers INTERFACE)
add_library(llarp-amalgum INTERFACE)


# helper function to link a library to llarp-base, enable lto, add to llarp-amalgum and then link to other libs
function(llarp_link_lib libname)
  message(DEBUG "created target: ${libname}")
  enable_lto(${libname})
  target_link_libraries(${libname} PUBLIC llarp-base ${ARGN})
  target_link_libraries(llarp-amalgum INTERFACE ${libname})
endfunction()

# internal public linkages of components
llarp_link_lib(llarp-cryptography llarp-libcrypt llarp-util llarp-types llarp-encoding)
llarp_link_lib(llarp-consensus llarp-context)
llarp_link_lib(llarp-layer-routing llarp-dht llarp-serialize llarp-encoding)


if(TARGET llarp-dns-systemd)
  llarp_link_lib(llarp-dns-systemd
    llarp-dns
    llarp-platform
  )
endif()

if(TARGET llarp-dns-apple)
  llarp_link_lib(llarp-dns-apple
    llarp-dns
    llarp-platform
  )
endif()

llarp_link_lib(llarp-platform llarp-util llarp-encoding)

llarp_link_lib(llarp-config
  llarp-util
  llarp-nodedb
  llarp-dns
  llarp-platform
)

llarp_link_lib(llarp-context
  llarp-config
  llarp-platform
  llarp-layers
  llarp-consensus
  llarp-cryptography
  llarp-serialize
)

llarp_link_lib(llarp-dht
  llarp-util
  llarp-types
  llarp-nodedb
  llarp-serialize
  llarp-encoding
)

llarp_link_lib(llarp-dns
  llarp-platform
  llarp-dns-platform
  llarp-config
  llarp-encoding
)

llarp_link_lib(llarp-nodedb
  llarp-cryptography
  llarp-util
  llarp-types
  llarp-platform
  llarp-serialize
  llarp-encoding
)

llarp_link_lib(llarp-util
  llarp-types
  llarp-encoding
  llarp-nodedb
  llarp-platform
)

# inter llarp-layer public/private linkage.
# when linking each layer, we consider the layer directly below private linkage and the layer above public linkage.
# this lets us hide functionality of layers below us when depended on by another component.
#
# from highest to lowest layer, the above layers are stacked as follows:
#
# platform (what lokinet snapps interact with, be it l3 os interaction or embedded lokinet)
# flow     (how we want to route and stripe over our onion routing)
# routing  (what we are onion routing)
# onion    (how the onion routing happens)
# link     (what we want to send over the wire and to where)
# wire     (what is actually sent over the wire)
#
function(link_llarp_layers)
  set(lib ${ARGV0})
  if(${ARGC} GREATER 1)
    llarp_link_lib(${ARGV1} ${lib})
    list(REMOVE_AT ARGV 1)
    target_link_libraries(${lib} PRIVATE ${ARGV1})
    # recursion :D
    link_llarp_layers(${ARGV})
  else()
    llarp_link_lib(${lib})
  endif()
endfunction()

link_llarp_layers(
  llarp-layer-platform
  llarp-layer-flow
  llarp-layer-routing
  llarp-layer-onion
  llarp-layer-link
  llarp-layer-wire
)

# set me to OFF to disable old codepath
set(use_old_impl ON)
if(use_old_impl)
  # flow layer (formerly llarp-service-deprecated-kitchensink)
  llarp_link_lib(llarp-layer-flow
    llarp-dns
    llarp-nodedb
    llarp-context
    llarp-layer-routing
    llarp-layer-onion
    llarp-dht
    llarp-platform
  )
  target_link_libraries(llarp-layers INTERFACE llarp-layer-flow)
endif()

target_link_libraries(llarp-layers INTERFACE
  llarp-layer-platform
  llarp-layer-flow
  llarp-layer-routing
  llarp-layer-onion
  llarp-layer-link
  llarp-layer-wire
)

llarp_link_lib(llarp-serialize
  llarp-types
  llarp-encoding
  llarp-util
  llarp-cryptography
  llarp-platform
  llarp-dns
  llarp-nodedb
  llarp-dht
  llarp-layers
)

llarp_link_lib(llarp-types
  llarp-encoding
  llarp-util
)

llarp_link_lib(llarp-encoding)


# per component external deps



target_link_libraries(llarp-cryptography PUBLIC
  sodium
)

target_link_libraries(llarp-types PUBLIC
  sodium
)

target_link_libraries(llarp-context PUBLIC
  CLI11
)

target_link_libraries(llarp-platform PUBLIC
  Threads::Threads
  base_libs
)

target_link_libraries(llarp-util PUBLIC
  filesystem
)

file(GLOB_RECURSE docs_SRC */*.hpp *.hpp)
set(DOCS_SRC ${docs_SRC} PARENT_SCOPE)
