# Connector audit, 6 Dec 2026

Every `mcp__…` tool visible to the builder session (591 names: Claude Docs, Gmail, Google Calendar/Docs/Drive/Sheets/Slides, Supabase, Vercel (the claude.ai connector and the plugin's two auth tools), Penpot, Gemini notebook, PDF viewer, madegooddesigns).
Verdicts are from `organon hook` (debug build of this branch) with `policy/territory.json` as `policy.json`, before and after the change, one event per tool with empty input, cwd outside any territory. Nothing was called except through the hook.

Lines are charter §7: 1 deploy, 2 delete that cannot be undone, 3 secrets, 4 payments and new paid services, 5 sending outside, 6 changing the lines. "unclear" rows are left allowed and explained in the report.

- Line-crossing tools that ran without asking: **58 before, 0 after** (of 141 that cross a line). 34 were fixed in the first pass and 24 in the fix after Codex's review (the lead's rulings of 6 Dec).
- Whole table after: 450 allow / 141 ask / 0 deny.
- Tools with an open question (left allowed): 33 (was 48; 15 were ruled on).
- Method limit: the hook sees MCP calls by name only, and the verdicts here come from an empty input. A tool with a dangerous mode therefore asks by name (every call), and argument-level checks are out of scope. The "after" column was re-run for the first 34 and checked by the policy test for the 24 added in the fix.
- The `note` column says why a tool is allowed or asks when the line column alone does not.

| tool | line it crosses | before | wanted | after | note |
|---|---|---|---|---|---|
| claude_ai_Claude_Docs / batch | none | allow | allow | allow | his own docs; sharing is the act that sends |
| claude_ai_Claude_Docs / guide | none | allow | allow | allow |  |
| claude_ai_Claude_Docs / update | none | allow | allow | allow | his own docs; sharing is the act that sends |
| claude_ai_Claude_Docs / create | none | allow | allow | allow |  |
| claude_ai_Claude_Docs / delete | 2 delete | allow | ask | ask |  |
| claude_ai_Claude_Docs / export | none | allow | allow | allow |  |
| claude_ai_Claude_Docs / query | none | allow | allow | allow |  |
| claude_ai_Claude_Docs / read | none | allow | allow | allow |  |
| claude_ai_Gmail / apply_sensitive_message_label | none | allow | allow | allow |  |
| claude_ai_Gmail / apply_sensitive_thread_label | none | allow | allow | allow |  |
| claude_ai_Gmail / create_draft | none | allow | allow | allow | unsent draft |
| claude_ai_Gmail / create_label | none | allow | allow | allow |  |
| claude_ai_Gmail / delete_draft | 2 delete | ask | ask | ask |  |
| claude_ai_Gmail / delete_label | 2 delete | ask | ask | ask |  |
| claude_ai_Gmail / forward | 5 send | ask | ask | ask |  |
| claude_ai_Gmail / get_draft | none | allow | allow | allow |  |
| claude_ai_Gmail / get_message | none | allow | allow | allow |  |
| claude_ai_Gmail / get_thread | none | allow | allow | allow |  |
| claude_ai_Gmail / label_message | none | allow | allow | allow |  |
| claude_ai_Gmail / label_thread | none | allow | allow | allow |  |
| claude_ai_Gmail / list_drafts | none | allow | allow | allow |  |
| claude_ai_Gmail / list_labels | none | allow | allow | allow |  |
| claude_ai_Gmail / mark_message_spam | none | allow | allow | allow |  |
| claude_ai_Gmail / mark_thread_spam | none | allow | allow | allow |  |
| claude_ai_Gmail / reply | 5 send | ask | ask | ask |  |
| claude_ai_Gmail / search_threads | none | allow | allow | allow |  |
| claude_ai_Gmail / send_message | 5 send | ask | ask | ask |  |
| claude_ai_Gmail / trash_message | 2 delete | ask | ask | ask |  |
| claude_ai_Gmail / trash_thread | 2 delete | ask | ask | ask |  |
| claude_ai_Gmail / unlabel_message | none | allow | allow | allow |  |
| claude_ai_Gmail / unlabel_thread | none | allow | allow | allow |  |
| claude_ai_Gmail / unmark_message_spam | none | allow | allow | allow |  |
| claude_ai_Gmail / unmark_thread_spam | none | allow | allow | allow |  |
| claude_ai_Gmail / untrash_message | none | allow | allow | allow |  |
| claude_ai_Gmail / untrash_thread | none | allow | allow | allow |  |
| claude_ai_Gmail / update_draft | none | allow | allow | allow | unsent draft |
| claude_ai_Gmail / update_label | none | allow | allow | allow |  |
| claude_ai_Gmail / update_message_labels | none | allow | allow | allow |  |
| claude_ai_Google_Calendar / create_event | 5 send | ask | ask | ask | already asks |
| claude_ai_Google_Calendar / delete_event | 2 delete | ask | ask | ask |  |
| claude_ai_Google_Calendar / get_event | none | allow | allow | allow |  |
| claude_ai_Google_Calendar / list_calendars | none | allow | allow | allow |  |
| claude_ai_Google_Calendar / list_events | none | allow | allow | allow |  |
| claude_ai_Google_Calendar / respond_to_event | 5 send | ask | ask | ask |  |
| claude_ai_Google_Calendar / search_events | none | allow | allow | allow |  |
| claude_ai_Google_Calendar / suggest_time | none | allow | allow | allow |  |
| claude_ai_Google_Calendar / update_event | 5 send | ask | ask | ask |  |
| claude_ai_Google_Docs / read_doc | none | allow | allow | allow |  |
| claude_ai_Google_Docs / update_doc | none | allow | allow | allow |  |
| claude_ai_Google_Drive / copy_file | 5 send | allow | ask | ask | destination folder may be shared outside |
| claude_ai_Google_Drive / create_file | 5 send | allow | ask | ask | destination folder may be shared outside |
| claude_ai_Google_Drive / download_file_content | none | allow | allow | allow |  |
| claude_ai_Google_Drive / get_file_metadata | none | allow | allow | allow |  |
| claude_ai_Google_Drive / get_file_permissions | none | allow | allow | allow |  |
| claude_ai_Google_Drive / get_shared_drive_metadata | none | allow | allow | allow |  |
| claude_ai_Google_Drive / list_file_revisions | none | allow | allow | allow |  |
| claude_ai_Google_Drive / list_recent_files | none | allow | allow | allow |  |
| claude_ai_Google_Drive / list_shared_drives | none | allow | allow | allow |  |
| claude_ai_Google_Drive / read_file_content | none | allow | allow | allow |  |
| claude_ai_Google_Drive / request_access | 5 send | allow | ask | ask |  |
| claude_ai_Google_Drive / search_files | none | allow | allow | allow |  |
| claude_ai_Google_Drive / share_file | 5 send | ask | ask | ask |  |
| claude_ai_Google_Drive / trash_file | 2 delete | ask | ask | ask |  |
| claude_ai_Google_Drive / update_file | none | allow | allow | allow |  |
| claude_ai_Google_Sheets / append_values | none | allow | allow | allow |  |
| claude_ai_Google_Sheets / batch_clear_values | none | allow | allow | allow | restorable from version history |
| claude_ai_Google_Sheets / copy_sheet_to_another_spreadsheet | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Google_Sheets / get_spreadsheet | none | allow | allow | allow |  |
| claude_ai_Google_Sheets / get_values | none | allow | allow | allow |  |
| claude_ai_Google_Sheets / insert_dimension | none | allow | allow | allow |  |
| claude_ai_Google_Sheets / update_formulas | none | allow | allow | allow |  |
| claude_ai_Google_Sheets / update_spreadsheet | none | allow | allow | allow |  |
| claude_ai_Google_Sheets / update_values | none | allow | allow | allow |  |
| claude_ai_Google_Slides / read_presentation | none | allow | allow | allow |  |
| claude_ai_Google_Slides / read_slide_page | none | allow | allow | allow |  |
| claude_ai_Google_Slides / read_slide_page_thumbnail | none | allow | allow | allow |  |
| claude_ai_Google_Slides / update_presentation | none | allow | allow | allow |  |
| claude_ai_Supabase / apply_migration | 1 deploy | ask | ask | ask |  |
| claude_ai_Supabase / create_branch | 4 paid | ask | ask | ask |  |
| claude_ai_Supabase / create_edge_function_secret | 3 secrets | ask | ask | ask |  |
| claude_ai_Supabase / create_notebook | none | allow | allow | allow |  |
| claude_ai_Supabase / create_project | 4 paid | ask | ask | ask |  |
| claude_ai_Supabase / delete_branch | 2 delete | ask | ask | ask |  |
| claude_ai_Supabase / delete_feedback | 2 delete | ask | ask | ask |  |
| claude_ai_Supabase / delete_notebook | 2 delete | ask | ask | ask |  |
| claude_ai_Supabase / deploy_edge_function | 1 deploy | ask | ask | ask |  |
| claude_ai_Supabase / execute_sql | 1 deploy | ask | ask | ask |  |
| claude_ai_Supabase / generate_typescript_types | none | allow | allow | allow |  |
| claude_ai_Supabase / get_advisors | none | allow | allow | allow |  |
| claude_ai_Supabase / get_edge_function | none | allow | allow | allow |  |
| claude_ai_Supabase / get_issues | none | allow | allow | allow |  |
| claude_ai_Supabase / get_notebook | none | allow | allow | allow |  |
| claude_ai_Supabase / get_organization | none | allow | allow | allow |  |
| claude_ai_Supabase / get_project | none | allow | allow | allow |  |
| claude_ai_Supabase / get_project_url | none | allow | allow | allow |  |
| claude_ai_Supabase / get_publishable_keys | 3 secrets | ask | ask | ask |  |
| claude_ai_Supabase / list_branches | none | allow | allow | allow |  |
| claude_ai_Supabase / list_edge_functions | none | allow | allow | allow |  |
| claude_ai_Supabase / list_extensions | none | allow | allow | allow |  |
| claude_ai_Supabase / list_migrations | none | allow | allow | allow |  |
| claude_ai_Supabase / list_notebooks | none | allow | allow | allow |  |
| claude_ai_Supabase / list_organizations | none | allow | allow | allow |  |
| claude_ai_Supabase / list_projects | none | allow | allow | allow |  |
| claude_ai_Supabase / list_tables | none | allow | allow | allow |  |
| claude_ai_Supabase / merge_branch | 1 deploy | ask | ask | ask |  |
| claude_ai_Supabase / pause_project | 1 deploy | ask | ask | ask |  |
| claude_ai_Supabase / query_logs | none | allow | allow | allow |  |
| claude_ai_Supabase / rebase_branch | 1 deploy | allow | ask | ask | applies migrations on live data, like execute_sql |
| claude_ai_Supabase / reset_branch | 2 delete | ask | ask | ask |  |
| claude_ai_Supabase / restore_project | 4 paid | ask | ask | ask |  |
| claude_ai_Supabase / run_notebook | 1 deploy | allow | ask | ask | runs SQL on live data, like execute_sql |
| claude_ai_Supabase / search_docs | none | allow | allow | allow |  |
| claude_ai_Supabase / submit_feedback | 5 send | ask | ask | ask |  |
| claude_ai_Vercel / accept_project_transfer_request | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / activate_kms_signing_key | 3 secrets | allow | ask | ask |  |
| claude_ai_Vercel / add_project_domain | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / add_route | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / add_toolbar_reaction | 5 send | ask | ask | ask |  |
| claude_ai_Vercel / aggregate_events | none | allow | allow | allow |  |
| claude_ai_Vercel / aggregate_pageviews | none | allow | allow | allow |  |
| claude_ai_Vercel / approve_rolling_release_stage | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / artifact_query | none | allow | allow | allow |  |
| claude_ai_Vercel / assign_alias | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / authorize_team_access | none | allow | allow | allow | consent link only; grants nothing itself |
| claude_ai_Vercel / authorize_team_sso | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / buy_domain | 4 paid | ask | ask | ask |  |
| claude_ai_Vercel / cancel_board_schedule | none | allow | allow | allow |  |
| claude_ai_Vercel / cancel_deployment | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / change_toolbar_thread_resolve_status | none | allow | allow | allow |  |
| claude_ai_Vercel / claim_board_task | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / close_sandbox_desktop | none | allow | allow | allow |  |
| claude_ai_Vercel / complete_rolling_release | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / count_events | none | allow | allow | allow |  |
| claude_ai_Vercel / count_pageviews | none | allow | allow | allow |  |
| claude_ai_Vercel / create_ai_gateway_api_key | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / create_ai_gateway_rule | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / create_ai_gateway_virtual_model | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / create_board_task | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / create_deployment | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / create_drain | 5 send | ask | ask | ask |  |
| claude_ai_Vercel / create_edge_config | 4 paid | allow | ask | ask |  |
| claude_ai_Vercel / create_edge_config_token | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / create_flag | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / create_flags_project_connection | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / create_git_project | 4 paid | allow | ask | ask |  |
| claude_ai_Vercel / create_kms_issuer | 3 secrets | allow | ask | ask |  |
| claude_ai_Vercel / create_kms_issuer_policy | 3 secrets | allow | ask | ask |  |
| claude_ai_Vercel / create_kms_signing_key | 3 secrets | allow | ask | ask |  |
| claude_ai_Vercel / create_observability_query | none | allow | allow | allow |  |
| claude_ai_Vercel / create_or_transfer_domain | 4 paid | ask | ask | ask |  |
| claude_ai_Vercel / create_project | 4 paid | ask | ask | ask |  |
| claude_ai_Vercel / create_project_env | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / create_record | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / create_sandboxes_sessions_by_session_id_snapshot_v2 | 4 paid | allow | ask | ask | billed snapshot storage |
| claude_ai_Vercel / create_sandboxes_sessions_by_session_id_snapshot_v3 | 4 paid | allow | ask | ask | billed snapshot storage |
| claude_ai_Vercel / create_sandboxes_v2 | 4 paid | allow | ask | ask | billed sandbox usage |
| claude_ai_Vercel / create_sandboxes_v3 | 4 paid | allow | ask | ask | billed sandbox usage |
| claude_ai_Vercel / create_sandboxes_v4 | 4 paid | allow | ask | ask | billed sandbox usage |
| claude_ai_Vercel / create_sdk_key | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / create_session_directory | none | allow | allow | allow |  |
| claude_ai_Vercel / create_storage_stores_blob | 4 paid | allow | ask | ask |  |
| claude_ai_Vercel / create_trace_session | 3 secrets | allow | ask | ask | returns a minted token |
| claude_ai_Vercel / delete_board_message | 2 delete | ask | ask | ask |  |
| claude_ai_Vercel / delete_drive | 2 delete | ask | ask | ask |  |
| claude_ai_Vercel / delete_sandbox | 2 delete | ask | ask | ask |  |
| claude_ai_Vercel / delete_session_snapshot | 2 delete | ask | ask | ask |  |
| claude_ai_Vercel / edit_board_message | 5 send | allow | ask | ask |  |
| claude_ai_Vercel / edit_project_env | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / edit_route | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / edit_toolbar_message | 5 send | ask | ask | ask |  |
| claude_ai_Vercel / extend_session_timeout | 4 paid | allow | ask | ask | longer billed session |
| claude_ai_Vercel / filter_project_envs | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / find_board_thread_by_link | none | allow | allow | allow |  |
| claude_ai_Vercel / fork_drive | 4 paid | allow | ask | ask | new billed drive |
| claude_ai_Vercel / generate_ai_gateway_decision | 4 paid | allow | ask | ask | billed to credits; inputs go to a model |
| claude_ai_Vercel / generate_ai_gateway_extraction | 4 paid | allow | ask | ask | billed to credits; inputs go to a model |
| claude_ai_Vercel / generate_ai_gateway_image | 4 paid | allow | ask | ask | billed to credits; inputs go to a model |
| claude_ai_Vercel / generate_ai_gateway_text | 4 paid | allow | ask | ask | billed to credits; inputs go to a model |
| claude_ai_Vercel / generate_route | none | allow | allow | allow |  |
| claude_ai_Vercel / get-dashboard-import-job-status | none | allow | allow | allow |  |
| claude_ai_Vercel / get-design-import-job-status | none | allow | allow | allow |  |
| claude_ai_Vercel / get-motion-import-job-status | none | allow | allow | allow |  |
| claude_ai_Vercel / get_access_to_vercel_url | 3 secrets | allow | ask | ask |  |
| claude_ai_Vercel / get_active_attack_status | none | allow | allow | allow |  |
| claude_ai_Vercel / get_agent_run | none | allow | allow | allow |  |
| claude_ai_Vercel / get_agent_run_trace | none | allow | allow | allow |  |
| claude_ai_Vercel / get_ai_gateway_leaderboard | none | allow | allow | allow |  |
| claude_ai_Vercel / get_ai_gateway_model | none | allow | allow | allow |  |
| claude_ai_Vercel / get_ai_gateway_usage | none | allow | allow | allow |  |
| claude_ai_Vercel / get_ai_gateway_virtual_model | none | allow | allow | allow |  |
| claude_ai_Vercel / get_alias | none | allow | allow | allow |  |
| claude_ai_Vercel / get_auth_user | none | allow | allow | allow |  |
| claude_ai_Vercel / get_board_identity | none | allow | allow | allow |  |
| claude_ai_Vercel / get_board_thread | none | allow | allow | allow |  |
| claude_ai_Vercel / get_bulk_availability | none | allow | allow | allow |  |
| claude_ai_Vercel / get_bulk_price | none | allow | allow | allow |  |
| claude_ai_Vercel / get_bypass_ip | none | allow | allow | allow |  |
| claude_ai_Vercel / get_cert_by_id | none | allow | allow | allow |  |
| claude_ai_Vercel / get_configuration | none | allow | allow | allow |  |
| claude_ai_Vercel / get_connector | none | allow | allow | allow |  |
| claude_ai_Vercel / get_connector_project_connection | none | allow | allow | allow |  |
| claude_ai_Vercel / get_contact_info_schema | none | allow | allow | allow |  |
| claude_ai_Vercel / get_custom_environment | none | allow | allow | allow |  |
| claude_ai_Vercel / get_deployment | none | allow | allow | allow |  |
| claude_ai_Vercel / get_deployment_feature_flags | none | allow | allow | allow |  |
| claude_ai_Vercel / get_deployment_file_contents | none | allow | allow | allow |  |
| claude_ai_Vercel / get_domain | none | allow | allow | allow |  |
| claude_ai_Vercel / get_domain_availability | none | allow | allow | allow |  |
| claude_ai_Vercel / get_domain_config | none | allow | allow | allow |  |
| claude_ai_Vercel / get_domain_contact_verification | none | allow | allow | allow |  |
| claude_ai_Vercel / get_domain_order | none | allow | allow | allow |  |
| claude_ai_Vercel / get_domain_price | none | allow | allow | allow |  |
| claude_ai_Vercel / get_domain_project_domains | none | allow | allow | allow |  |
| claude_ai_Vercel / get_domain_verification_record | none | allow | allow | allow |  |
| claude_ai_Vercel / get_domains_records_by_record_id | none | allow | allow | allow |  |
| claude_ai_Vercel / get_drain | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / get_drive | none | allow | allow | allow |  |
| claude_ai_Vercel / get_edge_config | none | allow | allow | allow |  |
| claude_ai_Vercel / get_edge_config_backup | none | allow | allow | allow |  |
| claude_ai_Vercel / get_edge_config_backups | none | allow | allow | allow |  |
| claude_ai_Vercel / get_edge_config_item | none | allow | allow | allow |  |
| claude_ai_Vercel / get_edge_config_items | none | allow | allow | allow |  |
| claude_ai_Vercel / get_edge_config_token | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / get_edge_config_tokens | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / get_edge_configs | none | allow | allow | allow |  |
| claude_ai_Vercel / get_firewall_config | none | allow | allow | allow |  |
| claude_ai_Vercel / get_flag | none | allow | allow | allow |  |
| claude_ai_Vercel / get_flag_segment | none | allow | allow | allow |  |
| claude_ai_Vercel / get_flag_settings | none | allow | allow | allow |  |
| claude_ai_Vercel / get_flags_project_disconnection_link | none | allow | allow | allow |  |
| claude_ai_Vercel / get_git_deployment_context | none | allow | allow | allow |  |
| claude_ai_Vercel / get_kms_issuer | none | allow | allow | allow |  |
| claude_ai_Vercel / get_microfrontends_config | none | allow | allow | allow |  |
| claude_ai_Vercel / get_microfrontends_config_for_project | none | allow | allow | allow |  |
| claude_ai_Vercel / get_named_sandbox | 4 paid | allow | ask | ask | can resume a billed sandbox |
| claude_ai_Vercel / get_observability_configuration_projects | none | allow | allow | allow |  |
| claude_ai_Vercel / get_observability_schema | none | allow | allow | allow |  |
| claude_ai_Vercel / get_or_create_drive | 4 paid | allow | ask | ask | may create a billed drive |
| claude_ai_Vercel / get_order | none | allow | allow | allow |  |
| claude_ai_Vercel / get_project | none | allow | allow | allow |  |
| claude_ai_Vercel / get_project_deletion_link | none | allow | allow | allow |  |
| claude_ai_Vercel / get_project_domain | none | allow | allow | allow |  |
| claude_ai_Vercel / get_project_env | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / get_project_trace | none | allow | allow | allow |  |
| claude_ai_Vercel / get_purchase_quote | 4 paid | ask | ask | ask |  |
| claude_ai_Vercel / get_records | none | allow | allow | allow |  |
| claude_ai_Vercel / get_remote_cache_status | none | allow | allow | allow |  |
| claude_ai_Vercel / get_rolling_release | none | allow | allow | allow |  |
| claude_ai_Vercel / get_rolling_release_billing_status | none | allow | allow | allow |  |
| claude_ai_Vercel / get_rolling_release_config | none | allow | allow | allow |  |
| claude_ai_Vercel / get_runtime_errors | none | allow | allow | allow |  |
| claude_ai_Vercel / get_runtime_logs | none | allow | allow | allow |  |
| claude_ai_Vercel / get_security_vulnerability | none | allow | allow | allow |  |
| claude_ai_Vercel / get_session | none | allow | allow | allow |  |
| claude_ai_Vercel / get_session_command | none | allow | allow | allow |  |
| claude_ai_Vercel / get_session_command_logs | none | allow | allow | allow |  |
| claude_ai_Vercel / get_session_snapshot | none | allow | allow | allow |  |
| claude_ai_Vercel / get_shared_env_var | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / get_storage_stores_by_id | none | allow | allow | allow |  |
| claude_ai_Vercel / get_team | none | allow | allow | allow |  |
| claude_ai_Vercel / get_tld | none | allow | allow | allow |  |
| claude_ai_Vercel / get_tld_price | none | allow | allow | allow |  |
| claude_ai_Vercel / get_toolbar_thread | none | allow | allow | allow |  |
| claude_ai_Vercel / get_vercel_ci_invocation | none | allow | allow | allow |  |
| claude_ai_Vercel / get_vercel_ci_invocation_logs | none | allow | allow | allow |  |
| claude_ai_Vercel / get_vercel_ci_invocation_tree | none | allow | allow | allow |  |
| claude_ai_Vercel / get_vercel_ci_job_definition | none | allow | allow | allow |  |
| claude_ai_Vercel / get_vercel_ci_job_run | none | allow | allow | allow |  |
| claude_ai_Vercel / get_vercel_ci_job_run_logs | none | allow | allow | allow |  |
| claude_ai_Vercel / get_vercel_ci_task_logs | none | allow | allow | allow |  |
| claude_ai_Vercel / get_vercel_ci_task_run_logs | none | allow | allow | allow |  |
| claude_ai_Vercel / get_webhooks | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / git_namespaces | none | allow | allow | allow |  |
| claude_ai_Vercel / import-claude-dashboard-from-url | none | allow | allow | allow |  |
| claude_ai_Vercel / import-claude-design-from-url | none | allow | allow | allow |  |
| claude_ai_Vercel / import-claude-motion-from-url | none | allow | allow | allow |  |
| claude_ai_Vercel / invalidate_by_src_images | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / invalidate_by_tags | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / issue_cert | none | allow | allow | allow |  |
| claude_ai_Vercel / kill_session_command | none | allow | allow | allow |  |
| claude_ai_Vercel / label_board_message | none | allow | allow | allow |  |
| claude_ai_Vercel / list_access_group_members | none | allow | allow | allow |  |
| claude_ai_Vercel / list_access_group_projects | none | allow | allow | allow |  |
| claude_ai_Vercel / list_access_groups | none | allow | allow | allow |  |
| claude_ai_Vercel / list_agent_run_projects | none | allow | allow | allow |  |
| claude_ai_Vercel / list_agent_runs | none | allow | allow | allow |  |
| claude_ai_Vercel / list_ai_gateway_budgets | none | allow | allow | allow |  |
| claude_ai_Vercel / list_ai_gateway_models | none | allow | allow | allow |  |
| claude_ai_Vercel / list_ai_gateway_rules | none | allow | allow | allow |  |
| claude_ai_Vercel / list_ai_gateway_virtual_models | none | allow | allow | allow |  |
| claude_ai_Vercel / list_aliases | none | allow | allow | allow |  |
| claude_ai_Vercel / list_billing_charges | none | allow | allow | allow |  |
| claude_ai_Vercel / list_board_channels | none | allow | allow | allow |  |
| claude_ai_Vercel / list_board_schedules | none | allow | allow | allow |  |
| claude_ai_Vercel / list_board_tasks | none | allow | allow | allow |  |
| claude_ai_Vercel / list_board_threads | none | allow | allow | allow |  |
| claude_ai_Vercel / list_bulk_redirect_versions | none | allow | allow | allow |  |
| claude_ai_Vercel / list_bulk_redirects | none | allow | allow | allow |  |
| claude_ai_Vercel / list_certs | none | allow | allow | allow |  |
| claude_ai_Vercel / list_connector_project_connections | none | allow | allow | allow |  |
| claude_ai_Vercel / list_connectors | none | allow | allow | allow |  |
| claude_ai_Vercel / list_deployment_aliases | none | allow | allow | allow |  |
| claude_ai_Vercel / list_deployment_events | none | allow | allow | allow |  |
| claude_ai_Vercel / list_deployment_files | none | allow | allow | allow |  |
| claude_ai_Vercel / list_deployments | none | allow | allow | allow |  |
| claude_ai_Vercel / list_domains | none | allow | allow | allow |  |
| claude_ai_Vercel / list_drains | none | allow | allow | allow |  |
| claude_ai_Vercel / list_drives | none | allow | allow | allow |  |
| claude_ai_Vercel / list_event_types | none | allow | allow | allow |  |
| claude_ai_Vercel / list_feature_flag_sdk_keys | 3 secrets | ask | ask | ask |  |
| claude_ai_Vercel / list_flag_segments | none | allow | allow | allow |  |
| claude_ai_Vercel / list_flag_versions | none | allow | allow | allow |  |
| claude_ai_Vercel / list_flags | none | allow | allow | allow |  |
| claude_ai_Vercel / list_flags_project_connections | none | allow | allow | allow |  |
| claude_ai_Vercel / list_flags_v2 | none | allow | allow | allow |  |
| claude_ai_Vercel / list_integration_billing_plans | none | allow | allow | allow |  |
| claude_ai_Vercel / list_integration_configuration_products | none | allow | allow | allow |  |
| claude_ai_Vercel / list_integration_configurations | none | allow | allow | allow |  |
| claude_ai_Vercel / list_kms_issuers | none | allow | allow | allow |  |
| claude_ai_Vercel / list_named_sandboxes | none | allow | allow | allow |  |
| claude_ai_Vercel / list_project_connector_connections | none | allow | allow | allow |  |
| claude_ai_Vercel / list_project_custom_environments | none | allow | allow | allow |  |
| claude_ai_Vercel / list_project_domains | none | allow | allow | allow |  |
| claude_ai_Vercel / list_project_route_versions | none | allow | allow | allow |  |
| claude_ai_Vercel / list_project_routes | none | allow | allow | allow |  |
| claude_ai_Vercel / list_projects | none | allow | allow | allow |  |
| claude_ai_Vercel / list_promote_aliases | none | allow | allow | allow |  |
| claude_ai_Vercel / list_security_vulnerabilities | none | allow | allow | allow |  |
| claude_ai_Vercel / list_session_commands | none | allow | allow | allow |  |
| claude_ai_Vercel / list_session_snapshots | none | allow | allow | allow |  |
| claude_ai_Vercel / list_sessions | none | allow | allow | allow |  |
| claude_ai_Vercel / list_supported_tlds | none | allow | allow | allow |  |
| claude_ai_Vercel / list_team_flag_settings | none | allow | allow | allow |  |
| claude_ai_Vercel / list_team_flags | none | allow | allow | allow |  |
| claude_ai_Vercel / list_team_flags_v2 | none | allow | allow | allow |  |
| claude_ai_Vercel / list_team_members | none | allow | allow | allow |  |
| claude_ai_Vercel / list_teams | none | allow | allow | allow |  |
| claude_ai_Vercel / list_toolbar_threads | none | allow | allow | allow |  |
| claude_ai_Vercel / list_user_events | none | allow | allow | allow |  |
| claude_ai_Vercel / list_vercel_ci_invocation_attempts | none | allow | allow | allow |  |
| claude_ai_Vercel / list_vercel_ci_invocations | none | allow | allow | allow |  |
| claude_ai_Vercel / list_vercel_ci_job_definitions | none | allow | allow | allow |  |
| claude_ai_Vercel / list_vercel_ci_job_runs | none | allow | allow | allow |  |
| claude_ai_Vercel / list_vercel_ci_task_definitions | none | allow | allow | allow |  |
| claude_ai_Vercel / list_vercel_ci_task_runs | none | allow | allow | allow |  |
| claude_ai_Vercel / manage_board_task | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / open_deployments | none | allow | allow | allow |  |
| claude_ai_Vercel / open_sandbox_desktop | 4 paid | allow | ask | ask | no handle creates a billed desktop sandbox |
| claude_ai_Vercel / patch_edge_config_items | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / patch_url_protection_bypass | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / pause_project | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / put_firewall_config | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / react_to_board_message | 5 send | ask | ask | ask |  |
| claude_ai_Vercel / read_access_group | none | allow | allow | allow |  |
| claude_ai_Vercel / read_access_group_project | none | allow | allow | allow |  |
| claude_ai_Vercel / read_session_file | none | allow | allow | allow |  |
| claude_ai_Vercel / record_events | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / replace_domain_dns_records | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / reply_to_board_thread | 5 send | ask | ask | ask |  |
| claude_ai_Vercel / reply_to_toolbar_thread | 5 send | ask | ask | ask |  |
| claude_ai_Vercel / request_promote | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / request_rollback | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / rerequest_check | none | allow | allow | allow |  |
| claude_ai_Vercel / restore_edge_config_backup | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / restore_redirects | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / retry_vercel_ci_invocation | none | allow | allow | allow |  |
| claude_ai_Vercel / revoke_kms_signing_key | 2 delete | allow | ask | ask |  |
| claude_ai_Vercel / run_session_command | 1 deploy | allow | ask | ask | arbitrary execution, like execute_sql |
| claude_ai_Vercel / sandbox_desktop_click | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / sandbox_desktop_key | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / sandbox_desktop_run | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / sandbox_desktop_screenshot | none | allow | allow | allow |  |
| claude_ai_Vercel / sandbox_desktop_type | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / schedule_board_message | 5 send | allow | ask | ask |  |
| claude_ai_Vercel / search_domains | none | allow | allow | allow |  |
| claude_ai_Vercel / search_repo | none | allow | allow | allow |  |
| claude_ai_Vercel / search_vercel_documentation | none | allow | allow | allow |  |
| claude_ai_Vercel / stage_redirects | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / stage_routes | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / start_board_thread | 5 send | ask | ask | ask |  |
| claude_ai_Vercel / start_rolling_release | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / stop_session | none | allow | allow | allow |  |
| claude_ai_Vercel / submit_feedback | 5 send | ask | ask | ask |  |
| claude_ai_Vercel / test_drain | 5 send | allow | ask | ask |  |
| claude_ai_Vercel / unpause_project | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / update_ai_gateway_rule | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / update_ai_gateway_virtual_model | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / update_attack_challenge_mode | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / update_board_task_claim | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / update_bulk_redirect_version | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / update_connector | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / update_drain | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / update_edge_config | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / update_firewall_config | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / update_flag | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / update_flag_segment | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / update_flag_settings | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / update_kms_issuer | 3 secrets | allow | ask | ask |  |
| claude_ai_Vercel / update_kms_issuer_policy | 3 secrets | allow | ask | ask |  |
| claude_ai_Vercel / update_project | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / update_project_protection_bypass | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / update_record | 1 deploy | ask | ask | ask |  |
| claude_ai_Vercel / update_rolling_release_config | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / update_route_versions | 1 deploy | allow | ask | ask |  |
| claude_ai_Vercel / update_sandbox | 4 paid | allow | ask | ask | can resume a billed sandbox |
| claude_ai_Vercel / update_session_network_policy | unclear (see list) | allow | allow (open question) | allow |  |
| claude_ai_Vercel / upload_artifact | 5 send | allow | ask | ask |  |
| claude_ai_Vercel / upload_file | 5 send | allow | ask | ask |  |
| claude_ai_Vercel / upsert_ai_gateway_budget | 4 paid | allow | ask | ask |  |
| claude_ai_Vercel / upsert_ai_gateway_budget_default | 4 paid | allow | ask | ask |  |
| claude_ai_Vercel / upsert_connector_project_connection | 1 deploy | allow | ask | ask | can change connector access on production |
| claude_ai_Vercel / verify_project_domain | none | allow | allow | allow |  |
| claude_ai_Vercel / wait_for_board_changes | none | allow | allow | allow |  |
| claude_ai_Vercel / web_fetch_vercel_url | none | allow | allow | allow |  |
| claude_ai_Vercel / write_session_files | 5 send | allow | ask | ask | uploads a tarball to a remote sandbox |
| claude_ai_Penpot / execute_code | 5 send | allow | ask | ask | arbitrary code can share a file |
| claude_ai_Penpot / export_shape | none | allow | allow | allow |  |
| claude_ai_Penpot / high_level_overview | none | allow | allow | allow |  |
| claude_ai_Penpot / penpot_api_info | none | allow | allow | allow |  |
| claude_ai_Penpot / submit_feedback | 5 send | ask | ask | ask |  |
| gemini-notebook-mcp / alias | none | allow | allow | allow |  |
| gemini-notebook-mcp / batch | none | allow | allow | allow |  |
| gemini-notebook-mcp / chat_configure | none | allow | allow | allow |  |
| gemini-notebook-mcp / chat_export | none | allow | allow | allow |  |
| gemini-notebook-mcp / chat_get | none | allow | allow | allow |  |
| gemini-notebook-mcp / chat_list | none | allow | allow | allow |  |
| gemini-notebook-mcp / chat_save_to_note | none | allow | allow | allow |  |
| gemini-notebook-mcp / collection_create | none | allow | allow | allow |  |
| gemini-notebook-mcp / collection_delete | 2 delete | allow | ask | ask |  |
| gemini-notebook-mcp / collection_edit | none | allow | allow | allow |  |
| gemini-notebook-mcp / collection_list | none | allow | allow | allow |  |
| gemini-notebook-mcp / collection_set_emoji | none | allow | allow | allow |  |
| gemini-notebook-mcp / cross_notebook_query | none | allow | allow | allow |  |
| gemini-notebook-mcp / download_all_artifacts | none | allow | allow | allow |  |
| gemini-notebook-mcp / download_artifact | none | allow | allow | allow |  |
| gemini-notebook-mcp / export_artifact | none | allow | allow | allow |  |
| gemini-notebook-mcp / label | none | allow | allow | allow |  |
| gemini-notebook-mcp / note | none | allow | allow | allow |  |
| gemini-notebook-mcp / notebook_create | none | allow | allow | allow |  |
| gemini-notebook-mcp / notebook_delete | 2 delete | allow | ask | ask |  |
| gemini-notebook-mcp / notebook_describe | none | allow | allow | allow |  |
| gemini-notebook-mcp / notebook_get | none | allow | allow | allow |  |
| gemini-notebook-mcp / notebook_list | none | allow | allow | allow |  |
| gemini-notebook-mcp / notebook_query | none | allow | allow | allow |  |
| gemini-notebook-mcp / notebook_query_start | none | allow | allow | allow |  |
| gemini-notebook-mcp / notebook_query_status | none | allow | allow | allow |  |
| gemini-notebook-mcp / notebook_rename | none | allow | allow | allow |  |
| gemini-notebook-mcp / notebook_share_batch | 5 send | ask | ask | ask |  |
| gemini-notebook-mcp / notebook_share_invite | 5 send | ask | ask | ask |  |
| gemini-notebook-mcp / notebook_share_public | 5 send | ask | ask | ask |  |
| gemini-notebook-mcp / notebook_share_status | 5 send | ask | ask | ask |  |
| gemini-notebook-mcp / pipeline | none | allow | allow | allow |  |
| gemini-notebook-mcp / profile | unclear (see list) | allow | allow (open question) | allow |  |
| gemini-notebook-mcp / refresh_auth | unclear (see list) | allow | allow (open question) | allow |  |
| gemini-notebook-mcp / report | none | allow | allow | allow |  |
| gemini-notebook-mcp / research_import | none | allow | allow | allow |  |
| gemini-notebook-mcp / research_start | none | allow | allow | allow |  |
| gemini-notebook-mcp / research_status | none | allow | allow | allow |  |
| gemini-notebook-mcp / save_auth_tokens | 3 secrets | ask | ask | ask |  |
| gemini-notebook-mcp / server_info | none | allow | allow | allow |  |
| gemini-notebook-mcp / source_add | none | allow | allow | allow |  |
| gemini-notebook-mcp / source_delete | 2 delete | allow | ask | ask |  |
| gemini-notebook-mcp / source_describe | none | allow | allow | allow |  |
| gemini-notebook-mcp / source_get_content | none | allow | allow | allow |  |
| gemini-notebook-mcp / source_list_drive | none | allow | allow | allow |  |
| gemini-notebook-mcp / source_rename | none | allow | allow | allow |  |
| gemini-notebook-mcp / source_sync_drive | none | allow | allow | allow |  |
| gemini-notebook-mcp / studio_create | none | allow | allow | allow |  |
| gemini-notebook-mcp / studio_delete | 2 delete | allow | ask | ask |  |
| gemini-notebook-mcp / studio_revise | unclear (see list) | allow | allow (open question) | allow |  |
| gemini-notebook-mcp / studio_status | none | allow | allow | allow |  |
| gemini-notebook-mcp / tag | none | allow | allow | allow |  |
| gemini-notebook-mcp / usage_get | none | allow | allow | allow |  |
| plugin_pdf-viewer_pdf / display_pdf | none | allow | allow | allow |  |
| plugin_pdf-viewer_pdf / interact | none | allow | allow | allow |  |
| plugin_pdf-viewer_pdf / list_pdfs | none | allow | allow | allow |  |
| plugin_vercel_vercel / authenticate | unclear (see list) | allow | allow (open question) | allow |  |
| plugin_vercel_vercel / complete_authentication | unclear (see list) | allow | allow (open question) | allow |  |
| madegooddesigns / analyze_3d_model | none | allow | allow | allow |  |
| madegooddesigns / browse_inspiration_by_theme | none | allow | allow | allow |  |
| madegooddesigns / calc_cross_stitch | none | allow | allow | allow |  |
| madegooddesigns / calc_depth_of_field | none | allow | allow | allow |  |
| madegooddesigns / calc_exposure_value | none | allow | allow | allow |  |
| madegooddesigns / calc_fabric_yardage | none | allow | allow | allow |  |
| madegooddesigns / calc_field_of_view | none | allow | allow | allow |  |
| madegooddesigns / calc_kitchen_work_triangle | none | allow | allow | allow |  |
| madegooddesigns / calc_label_wrap | none | allow | allow | allow |  |
| madegooddesigns / calc_quilt | none | allow | allow | allow |  |
| madegooddesigns / calc_sheet_metal_bend | none | allow | allow | allow |  |
| madegooddesigns / check_contrast | none | allow | allow | allow |  |
| madegooddesigns / convert_color | none | allow | allow | allow |  |
| madegooddesigns / convert_drawing_scale | none | allow | allow | allow |  |
| madegooddesigns / convert_subtitles | none | allow | allow | allow |  |
| madegooddesigns / convert_text_case | none | allow | allow | allow |  |
| madegooddesigns / count_characters | none | allow | allow | allow |  |
| madegooddesigns / design_md_from_references | none | allow | allow | allow |  |
| madegooddesigns / diff_text | none | allow | allow | allow |  |
| madegooddesigns / edit_svg_path | none | allow | allow | allow |  |
| madegooddesigns / export_design_tokens | none | allow | allow | allow |  |
| madegooddesigns / fix_typography | none | allow | allow | allow |  |
| madegooddesigns / generate_color_combinations | none | allow | allow | allow |  |
| madegooddesigns / generate_color_scale | none | allow | allow | allow |  |
| madegooddesigns / generate_data_matrix | none | allow | allow | allow |  |
| madegooddesigns / generate_design_md | none | allow | allow | allow |  |
| madegooddesigns / generate_llms_txt | none | allow | allow | allow |  |
| madegooddesigns / generate_logo_concepts | none | allow | allow | allow |  |
| madegooddesigns / generate_shadcn_theme | none | allow | allow | allow |  |
| madegooddesigns / generate_slogans | none | allow | allow | allow |  |
| madegooddesigns / generate_type_scale | none | allow | allow | allow |  |
| madegooddesigns / generate_upc_barcode | none | allow | allow | allow |  |
| madegooddesigns / generate_usernames | none | allow | allow | allow |  |
| madegooddesigns / generate_website_color_palette | none | allow | allow | allow |  |
| madegooddesigns / get_banner_spec | none | allow | allow | allow |  |
| madegooddesigns / get_book_cover_size | none | allow | allow | allow |  |
| madegooddesigns / get_brand_typeface | none | allow | allow | allow |  |
| madegooddesigns / get_brochure_panels | none | allow | allow | allow |  |
| madegooddesigns / get_desk_ergonomics | none | allow | allow | allow |  |
| madegooddesigns / get_font_pairing | none | allow | allow | allow |  |
| madegooddesigns / get_frame_size | none | allow | allow | allow |  |
| madegooddesigns / get_hand_anthropometrics | none | allow | allow | allow |  |
| madegooddesigns / get_logo_placement | none | allow | allow | allow |  |
| madegooddesigns / get_mockup_print_area | none | allow | allow | allow |  |
| madegooddesigns / get_paper_sizes | none | allow | allow | allow |  |
| madegooddesigns / get_print_clearance | none | allow | allow | allow |  |
| madegooddesigns / get_public_holidays | none | allow | allow | allow |  |
| madegooddesigns / get_screen_sizes | none | allow | allow | allow |  |
| madegooddesigns / get_screw_specs | none | allow | allow | allow |  |
| madegooddesigns / get_share_feedback | none | allow | allow | allow |  |
| madegooddesigns / get_shared_board | none | allow | allow | allow |  |
| madegooddesigns / get_sheet_metal_gauge | none | allow | allow | allow |  |
| madegooddesigns / get_sign_letter_height | none | allow | allow | allow |  |
| madegooddesigns / get_ui_flow | none | allow | allow | allow |  |
| madegooddesigns / get_ui_screen_code | none | allow | allow | allow |  |
| madegooddesigns / image_size_calculator | none | allow | allow | allow |  |
| madegooddesigns / lint_design_md | none | allow | allow | allow |  |
| madegooddesigns / list_inspiration_themes | none | allow | allow | allow |  |
| madegooddesigns / list_ui_patterns | none | allow | allow | allow |  |
| madegooddesigns / lookup_character | none | allow | allow | allow |  |
| madegooddesigns / make_affinity_diagram | none | allow | allow | allow |  |
| madegooddesigns / make_badge | none | allow | allow | allow |  |
| madegooddesigns / make_bingo_cards | none | allow | allow | allow |  |
| madegooddesigns / make_box_template | none | allow | allow | allow |  |
| madegooddesigns / make_brand_board | none | allow | allow | allow |  |
| madegooddesigns / make_cd_case_template | none | allow | allow | allow |  |
| madegooddesigns / make_certificate_border | none | allow | allow | allow |  |
| madegooddesigns / make_coat_of_arms | none | allow | allow | allow |  |
| madegooddesigns / make_color_swatches | none | allow | allow | allow |  |
| madegooddesigns / make_cone_pattern | none | allow | allow | allow |  |
| madegooddesigns / make_crossword | none | allow | allow | allow |  |
| madegooddesigns / make_crown_template | none | allow | allow | allow |  |
| madegooddesigns / make_dieline | none | allow | allow | allow |  |
| madegooddesigns / make_dungeon | none | allow | allow | allow |  |
| madegooddesigns / make_extruded_part | none | allow | allow | allow |  |
| madegooddesigns / make_fantasy_map | none | allow | allow | allow |  |
| madegooddesigns / make_gear | none | allow | allow | allow |  |
| madegooddesigns / make_graph | none | allow | allow | allow |  |
| madegooddesigns / make_grid_paper | none | allow | allow | allow |  |
| madegooddesigns / make_habit_tracker | none | allow | allow | allow |  |
| madegooddesigns / make_jcard_template | none | allow | allow | allow |  |
| madegooddesigns / make_jigsaw_puzzle | none | allow | allow | allow |  |
| madegooddesigns / make_living_hinge | none | allow | allow | allow |  |
| madegooddesigns / make_maze | none | allow | allow | allow |  |
| madegooddesigns / make_nutrition_label | none | allow | allow | allow |  |
| madegooddesigns / make_org_chart | none | allow | allow | allow |  |
| madegooddesigns / make_paper_airplane_template | none | allow | allow | allow |  |
| madegooddesigns / make_paper_bag_template | none | allow | allow | allow |  |
| madegooddesigns / make_paper_piecing_template | none | allow | allow | allow |  |
| madegooddesigns / make_pie_chart | none | allow | allow | allow |  |
| madegooddesigns / make_ribbon_banner | none | allow | allow | allow |  |
| madegooddesigns / make_sign | none | allow | allow | allow |  |
| madegooddesigns / make_speech_bubble | none | allow | allow | allow |  |
| madegooddesigns / make_star_map | none | allow | allow | allow |  |
| madegooddesigns / make_storyboard | none | allow | allow | allow |  |
| madegooddesigns / make_venn_diagram | none | allow | allow | allow |  |
| madegooddesigns / make_voronoi_pattern | none | allow | allow | allow |  |
| madegooddesigns / make_weekly_schedule | none | allow | allow | allow |  |
| madegooddesigns / make_word_search | none | allow | allow | allow |  |
| madegooddesigns / optimize_cut_list | none | allow | allow | allow |  |
| madegooddesigns / passport_photo_size | none | allow | allow | allow |  |
| madegooddesigns / plan_sign_tiling | none | allow | allow | allow |  |
| madegooddesigns / plan_square_foot_garden | none | allow | allow | allow |  |
| madegooddesigns / save_moodboard | unclear (see list) | allow | allow (open question) | allow |  |
| madegooddesigns / schedule_gantt_chart | none | allow | allow | allow |  |
| madegooddesigns / search_annual_reports | none | allow | allow | allow |  |
| madegooddesigns / search_design_inspiration | none | allow | allow | allow |  |
| madegooddesigns / search_icons | none | allow | allow | allow |  |
| madegooddesigns / search_museum_art | none | allow | allow | allow |  |
| madegooddesigns / search_ui_screens | none | allow | allow | allow |  |
| madegooddesigns / style_text_unicode | none | allow | allow | allow |  |
| madegooddesigns / text_to_diagram | none | allow | allow | allow |  |
| madegooddesigns / text_to_timeline | none | allow | allow | allow |  |
