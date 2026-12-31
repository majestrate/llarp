include(Version)

target_sources(lokinet-cryptography PRIVATE
  crypto/crypto_libsodium.cpp
  crypto/crypto.cpp
  crypto/encrypted_frame.cpp
  crypto/types.cpp
  serialize/crypto.cpp
)

add_library(lokinet-util
  STATIC
  constants/files.cpp
  util/alloc.cpp
  ${CMAKE_CURRENT_BINARY_DIR}/constants/version.cpp
  encoding/base32z.cpp
  encoding/bt_producer.cpp
  encoding/bt_serialize.cpp
  encoding/bt_value.cpp
  encoding/bt_value_producer.cpp
  encoding/hex.cpp
  path/path_types.cpp
  util/aligned.cpp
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
target_compile_definitions(lokinet-util PUBLIC
  LOGGING_SOURCE_ROOT="${path_escaped}"
)
add_dependencies(lokinet-util genversion)
target_link_libraries(lokinet-util PRIVATE GeoIP)

# lokinet-platform holds all platform specific code
add_library(lokinet-platform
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
  target_sources(lokinet-platform PRIVATE android/ifaddrs.c)
endif()

if(WITH_IOURING)
  target_sources(lokinet-platform PRIVATE ev/io_uring.cpp)
  target_compile_definitions(lokinet-platform PRIVATE -DUSE_IO_URING)
  target_link_libraries(lokinet-platform PUBLIC uring)
else()
  target_sources(lokinet-platform PRIVATE ev/libuv.cpp)
  target_link_libraries(lokinet-platform PUBLIC uvw)
endif()

if(CMAKE_SYSTEM_NAME MATCHES "Linux")
  target_sources(lokinet-platform PRIVATE linux/dbus.cpp vpn/linux.cpp)
  if(WITH_SYSTEMD AND (NOT STATIC_LINK))
    target_sources(lokinet-platform PRIVATE linux/sd_service_manager.cpp)
  else()
    target_sources(lokinet-platform PRIVATE util/nop_service_manager.cpp)
  endif()
else()
  target_sources(lokinet-platform PRIVATE util/nop_service_manager.cpp)
endif()

target_sources(lokinet-platform PRIVATE net/posix.cpp)

# lokinet-dns is the dns parsing and hooking library that we use to
# parse modify and reconstitute dns wire proto, dns queries and RR
# should have no concept of dns caching, this is left as an implementation
# detail of dns resolvers (LATER: make separate lib for dns resolvers)
add_library(lokinet-dns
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
add_library(lokinet-dns-platform INTERFACE)
if(WITH_SYSTEMD AND (NOT STATIC_LINK))
  add_library(lokinet-dns-systemd STATIC dns/nm_platform.cpp dns/sd_platform.cpp)
  target_link_libraries(lokinet-dns-platform INTERFACE lokinet-dns-systemd)
endif()
if(APPLE)
  add_library(lokinet-dns-apple STATIC dns/apple_platform.cpp)
  target_link_libraries(lokinet-dns-platform INTERFACE lokinet-dns-apple)
endif()

# lokinet-nodedb holds all types and logic for storing parsing and constructing
# nodedb data published to the network and versions of it stored locally
add_library(lokinet-nodedb
  STATIC
  bootstrap.cpp
  dht/kademlia.cpp
  dht/key.cpp
  net/address_info.cpp
  net/exit_info.cpp
  net/traffic_policy.cpp
  nodedb.cpp
  profiling.cpp
  router_contact.cpp
  router_id.cpp
  router_version.cpp
  serialize/dns.cpp
  serialize/net.cpp
  serialize/rc.cpp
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
target_sources(lokinet-nodedb PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/bootstrap-fallbacks.cpp")


# lokinet-config is for all configuration types and parsers
add_library(lokinet-config
  STATIC
  config/config.cpp
  config/definition.cpp
  config/ini.cpp
  config/key_manager.cpp)

# lokinet-consensus is for deriving and tracking network consensus state for both service nodes and clients
add_library(lokinet-consensus
  STATIC
  consensus/reachability_testing.cpp
)

# lokinet-dht holds all logic related to interacting with and participating in the DHT hashring
add_library(lokinet-dht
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
  serialize/dht.cpp
  dht/publishservicejob.cpp
  dht/recursiverouterlookup.cpp
  dht/serviceaddresslookup.cpp
  dht/taglookup.cpp
)

# lokinet-layer-flow is the flow layer which sits atop the routing layer which manages
# flows between lokinet snapp endpoints be they .loki or .snode
add_library(lokinet-layer-flow
  STATIC
  layers/flow/stub.cpp # todo: remove me
)


# lokinet-layer-onion is the "dumb" onion routing layer with builds manages and does i/o
# with onion paths. onion paths anonymize routing layer pdu.
add_library(lokinet-layer-onion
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

# lokinet-layer-wire is a layer 1 analog which splits up
# layer 2 frames into layer 1 symbols which in the case of iwp are encrypted udp/ip packets
add_library(lokinet-layer-wire
  STATIC
  iwp/hasher.cpp
  iwp/iwp.cpp
  iwp/linklayer.cpp
  iwp/message_buffer.cpp
  iwp/session.cpp
  iwp/worker.cpp
)

# lokinet-layer-link is for our layer 2 analog which splits up layer 2 frames into
# a series of layer 1 symbols which are then transmitted between lokinet instances
add_library(lokinet-layer-link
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
  serialize/link.cpp
)

# lokinet-context holds the contextualized god objects for a lokinet instance
# it is what any main function would link to in practice but it is hidden behind an interface library (lokinet-amalgum)
add_library(lokinet-context
  STATIC
  context.cpp
  link/link_manager.cpp
  router/i_outbound_message_handler.cpp
  router/outbound_message_handler.cpp
  router/connect_reachability_tracker.cpp
  router/outbound_session_maker.cpp
  router/rc_lookup_handler.cpp
  router/rc_gossiper.cpp
  router/router.cpp
  router/route_poker.cpp
)

# lokinet-layer-routing holds logic related to the routing layer
# routing layer is anonymized over the onion layer
add_library(lokinet-layer-routing
  STATIC
  routing/dht_message.cpp
  routing/message_parser.cpp
  routing/path_confirm_message.cpp
  routing/path_latency_message.cpp
  routing/path_transfer_message.cpp
  routing/transfer_traffic_message.cpp
  routing/message.cpp
  serialize/routing.cpp
)

# flow layer (formerly lokinet-service-deprecated-kitchensink)
add_library(lokinet-flow-layer
  STATIC
  endpoint_base.cpp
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
  service/name.cpp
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
  serialize/service.cpp
)

add_library(lokinet-layer-platform
  STATIC
  layers/platform/stub.cpp # todo: remove me
)


# interface library for setting commone includes, linkage and flags.
add_library(lokinet-base INTERFACE)
target_include_directories(lokinet-base
  INTERFACE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/include
)
target_link_libraries(lokinet-base INTERFACE spdlog::spdlog fmt::fmt lokinet-cryptography)

# interface libraries for internal linkage
add_library(lokinet-layers INTERFACE)
add_library(lokinet-amalgum INTERFACE)


# helper function to link a library to lokinet-base, enable lto, add to lokinet-amalgum and then link to other libs
function(lokinet_link_lib libname)
  message(DEBUG "created target: ${libname}")
  enable_lto(${libname})
  target_link_libraries(${libname} PUBLIC lokinet-base ${ARGN})
  target_link_libraries(lokinet-amalgum INTERFACE ${libname})
endfunction()

# internal public linkages of components
lokinet_link_lib(lokinet-util)
lokinet_link_lib(lokinet-cryptography lokinet-libcrypt lokinet-util)
lokinet_link_lib(lokinet-consensus lokinet-context)
lokinet_link_lib(lokinet-layer-routing lokinet-dht)


if(TARGET lokinet-dns-systemd)
  lokinet_link_lib(lokinet-dns-systemd
    lokinet-dns
    lokinet-platform
  )
endif()

if(TARGET lokinet-dns-apple)
  lokinet_link_lib(lokinet-dns-apple
    lokinet-dns
    lokinet-platform
  )
endif()

lokinet_link_lib(lokinet-platform lokinet-util)

lokinet_link_lib(lokinet-config
  lokinet-util
  lokinet-nodedb
  lokinet-dns
  lokinet-platform
)

lokinet_link_lib(lokinet-context
  lokinet-config
  lokinet-platform
  lokinet-layers
  lokinet-consensus
  lokinet-cryptography
)

lokinet_link_lib(lokinet-dht
  lokinet-util
  lokinet-nodedb
)

lokinet_link_lib(lokinet-dns
  lokinet-platform
  lokinet-dns-platform
  lokinet-config
)

lokinet_link_lib(lokinet-nodedb
  lokinet-cryptography
  lokinet-util
  lokinet-platform
)

lokinet_link_lib(lokinet-util
  lokinet-nodedb
  lokinet-platform
)

# inter lokinet-layer public/private linkage.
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
function(link_lokinet_layers)
  set(lib ${ARGV0})
  if(${ARGC} GREATER 1)
    lokinet_link_lib(${ARGV1} ${lib})
    list(REMOVE_AT ARGV 1)
    target_link_libraries(${lib} PRIVATE ${ARGV1})
    # recursion :D
    link_lokinet_layers(${ARGV})
  else()
    lokinet_link_lib(${lib})
  endif()
endfunction()

link_lokinet_layers(
  lokinet-layer-platform
  lokinet-layer-flow
  lokinet-layer-routing
  lokinet-layer-onion
  lokinet-layer-link
  lokinet-layer-wire
)

# set me to OFF to disable old codepath
set(use_old_impl ON)
if(use_old_impl)
  # flow layer (formerly lokinet-service-deprecated-kitchensink)
  lokinet_link_lib(lokinet-flow-layer
    lokinet-dns
    lokinet-nodedb
    lokinet-context
    lokinet-layer-routing
    lokinet-layer-onion
    lokinet-dht
    lokinet-platform
  )
  target_link_libraries(lokinet-layers INTERFACE lokinet-flow-layer)
endif()

target_link_libraries(lokinet-layers INTERFACE
  lokinet-layer-platform
  lokinet-layer-flow
  lokinet-layer-routing
  lokinet-layer-onion
  lokinet-layer-link
  lokinet-layer-wire
)


# per component external deps



target_link_libraries(lokinet-cryptography PUBLIC
  sodium
)

target_link_libraries(lokinet-context PUBLIC
  CLI11
)

target_link_libraries(lokinet-platform PUBLIC
  Threads::Threads
  base_libs
)

target_link_libraries(lokinet-util PUBLIC
  filesystem
)

file(GLOB_RECURSE docs_SRC */*.hpp *.hpp)
set(DOCS_SRC ${docs_SRC} PARENT_SCOPE)
