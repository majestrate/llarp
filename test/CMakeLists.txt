add_subdirectory(Catch2)
add_executable(testAll
  # helpers
  check_main.cpp
  mocks/mock_hop_handler.cpp
  mocks/mock_link.cpp
  mocks/mock_route_manager.cpp
  mocks/mock_router_subsystems.cpp
  mocks/mock_routing_handler.cpp
  mocks/mock_service.cpp
  test_router_harness.cpp
  test_util.cpp
  # actual test cases
  test_subsystem_mocks.cpp
  config/test_llarp_config_definition.cpp
  config/test_llarp_config_ini.cpp
  config/test_llarp_config_output.cpp
  config/test_llarp_config_values.cpp
  consensus/test_reachability_testing.cpp
  crypto/test_llarp_crypto_types.cpp
  crypto/test_llarp_crypto.cpp
  crypto/test_llarp_key_manager.cpp
  dht/test_llarp_dht_bucket.cpp
  dht/test_llarp_dht_messages.cpp
  dht/test_llarp_hopstats.cpp
  dns/test_llarp_dns_dns.cpp
  encoding/test_bt_encoding.cpp
  ev/test_llarp_ev.cpp
  handlers/test_tun_exit.cpp
  net/test_llarp_net.cpp
  net/test_sock_addr.cpp
  nodedb/test_nodedb.cpp
  path/cascade_e2e_harness.cpp
  path/test_4hop_cascade_dataplane_e2e.cpp
  path/test_4hop_cascade_e2e.cpp
  path/test_4hop_cascade_services_e2e.cpp
  path/test_path.cpp
  path/test_path_builder.cpp
  path/test_path_context.cpp
  runtime/test_llarp_runtime_actor.cpp
  runtime/test_llarp_runtime_completion_promise.cpp
  path/test_path_build_failures.cpp
  profiling/test_llarp_profiling.cpp
  router/test_connect_reachability_tracker.cpp
  router/test_outbound_message_handler_fairness.cpp
  router/test_rc_gossiper_and_lookup.cpp
  router/test_router_fixes.cpp
  link/test_iwp_messages.cpp
  link/test_link_factory.cpp
  link/test_link_message_parser.cpp
  router/test_llarp_router_version.cpp
  router/test_llarp_rc_caps.cpp
  routing/test_llarp_routing_messages.cpp
  routing/test_llarp_routing_transfer_traffic.cpp
  routing/test_llarp_routing_obtainexitmessage.cpp
  service/test_endpoint_crypto.cpp
  service/test_intro_diversity.cpp
  service/test_llarp_service_address.cpp
  service/test_llarp_service_auth_and_session.cpp
  service/test_llarp_service_identity.cpp
  service/test_llarp_service_lookup.cpp
  service/test_llarp_service_name.cpp
  service/test_llarp_service_protocol.cpp
  util/thread/test_llarp_util_queue_manager.cpp
  util/thread/test_llarp_util_queue.cpp
  util/test_llarp_util_bits.cpp
  util/test_llarp_util_decaying_hashset.cpp
  util/test_llarp_util_codel.cpp
  util/test_llarp_util_fair_queue.cpp
  util/test_llarp_util_fairness_metrics.cpp
  util/test_llarp_util_fd.cpp
  util/test_llarp_util_log_level.cpp
  util/test_llarp_util_mem.cpp
  util/test_llarp_util_replay_filter.cpp
  util/test_llarp_util_rotating_bloom_filter.cpp
  util/test_llarp_util_splitmix64.cpp
  util/test_llarp_util_str.cpp
  util/test_llarp_util_time.cpp
  vpn/test_packet_router.cpp
  test_llarp_encrypted_frame.cpp
  test_llarp_router_contact.cpp)


if(WITH_PEERSTATS_BACKEND)
  target_sources(testAll PRIVATE
    peerstats/test_peer_db.cpp
    peerstats/test_peer_types.cpp)
endif()

target_link_libraries(testAll PUBLIC llarp-amalgum Catch2::Catch2)
target_include_directories(testAll PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_custom_target(check COMMAND testAll)
