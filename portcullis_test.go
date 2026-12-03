package portcullis_test

import (
	"encoding/base64"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/docker/portcullis"
)

// knownToken is one token shape the catalogue has to detect.
type knownToken struct {
	name string
	text string
}

// knownTokens returns a fixture for each of those shapes.
func knownTokens() []knownToken {
	return []knownToken{
		{"github_pat", "ghp_" + strings.Repeat("A", 30) + "0uCPlr"},
		{"aws_access_key_id", "AKIA" + "RZPUZDIKQEXAMPLE"},
		{"docker_pat", "dckr_pat_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"docker_oat", "dckr_oat_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		// Patterns added on top of the upstream catalogue. Each value
		// is split across string concatenation so the verbatim token
		// never appears on a single source line in case downstream
		// tooling scans the test file itself.
		{"openai_project_key", "sk-proj-" + strings.Repeat("A", 25) + "T3Blbk" + "FJ" + strings.Repeat("B", 25)},
		{"anthropic_api_key", "sk-ant-" + "api03-" + strings.Repeat("X", 93) + "AA"},
		{"google_api_key", "AIza" + strings.Repeat("a", 35)},
		{"google_oauth_client_secret", "GOCSPX-" + strings.Repeat("a", 28)},
		{"digitalocean_pat", "dop_v1_" + strings.Repeat("a", 64)},
		{"stripe_webhook_signing_secret", "whsec_" + strings.Repeat("a", 40)},
		{"jfrog_api_key", "AKCp" + strings.Repeat("a", 73)},
		{"sentry_user_auth_token", "sntrys_" + "eyJ" + strings.Repeat("a", 60)},
		{"stripe_restricted_key_test", "rk_test_" + strings.Repeat("a", 24)},
		{"stripe_restricted_key_live", "rk_live_" + strings.Repeat("a", 24)},
		{"notion_integration_token", "ntn_" + strings.Repeat("a", 46)},
		{"gitlab_pipeline_trigger_token", "glptt-" + strings.Repeat("a", 40)},
		{"vault_service_token", "hvs." + strings.Repeat("a", 95)},
		{"vault_service_token_long", "hvs." + strings.Repeat("a", 180)},
		{"slack_rotating_refresh_token", "xoxe-" + strings.Repeat("a", 60)},
		{"slack_rotating_user_token", "xoxe.xoxp-" + strings.Repeat("a", 50)},
		{"slack_rotating_bot_token", "xoxe.xoxb-" + strings.Repeat("a", 50)},
		{"slack_rotating_long_token", "xoxe.xoxp-" + strings.Repeat("a", 250)},
		{"replicate_api_token", "r8_" + strings.Repeat("a", 37)},
		{"atlassian_cloud_api_token", "ATATT3xFfGF0" + strings.Repeat("a", 200)},
		{"digitalocean_oauth_token", "doo_v1_" + strings.Repeat("a", 64)},
		{"digitalocean_oauth_refresh", "dor_v1_" + strings.Repeat("a", 64)},
		// Second batch of additions (Discord / Telegram / Fly.io / LLM
		// providers / data-store URIs / Cloudflare Origin CA / etc.).
		{"discord_bot_token", "MTI" + strings.Repeat("a", 22) + "." + strings.Repeat("b", 6) + "." + strings.Repeat("c", 30)},
		{"discord_bot_token_n_prefix", "NDQ" + strings.Repeat("a", 22) + "." + strings.Repeat("b", 6) + "." + strings.Repeat("c", 30)},
		{"discord_webhook_url", "https://discord.com/api/webhooks/1174109840998400000/" + strings.Repeat("a", 60)},
		{"discord_webhook_legacy", "https://discordapp.com/api/webhooks/1174109840998400000/" + strings.Repeat("a", 60)},
		{"telegram_bot_token", strings.Repeat("1", 10) + ":AA" + strings.Repeat("a", 33)},
		{"flyio_macaroon", "FlyV1 " + "fm2_" + strings.Repeat("a", 80)},
		{"groq_api_key", "gsk_" + strings.Repeat("a", 52)},
		{"perplexity_api_key", "pplx-" + strings.Repeat("a", 48)},
		{"xai_api_key", "xai-" + strings.Repeat("a", 80)},
		{"cohere_api_key", "co_" + strings.Repeat("a", 40)},
		{"buildkite_agent_token", "bkua_" + strings.Repeat("a", 40)},
		{"circleci_project_token", "CCIPRJ_someorg_" + strings.Repeat("a", 40)},
		{"cloudinary_url", "cloudinary://" + strings.Repeat("1", 15) + ":" + strings.Repeat("a", 27) + "@" + strings.Repeat("b", 10)},
		{"mongodb_conn_string", "mongodb+srv://user:" + strings.Repeat("p", 24) + "@cluster.mongodb.net"},
		{"postgres_conn_string", "postgresql://user:" + strings.Repeat("p", 24) + "@db.example.com"},
		{"azure_storage_conn", "DefaultEndpointsProtocol=https;AccountName=mystorage;AccountKey=" + strings.Repeat("YWFh", 21) + "YQ=="},
		{"mapbox_secret_key", "sk." + strings.Repeat("a", 60) + "." + strings.Repeat("b", 22)},
		{"vault_batch_token", "hvb." + strings.Repeat("a", 100)},
		{"vault_recovery_token", "hvr." + strings.Repeat("a", 100)},
		{"netlify_pat", "nfp_" + strings.Repeat("a", 40)},
		{"asana_pat", "1/" + strings.Repeat("1", 16) + ":" + strings.Repeat("a", 32)},
		{"cloudflare_origin_ca_key", "v1.0-" + strings.Repeat("a", 32) + "-" + strings.Repeat("b", 146)},
		{"age_secret_key", "AGE-SECRET-KEY-1" + strings.Repeat("Q", 52) + "8H00W3"},
		// Third batch of additions — vendor-prefixed credentials
		// confirmed against gitleaks default rules and vendor docs.
		{"onepassword_service_account", "ops_eyJ" + strings.Repeat("a", 260)},
		{"openrouter_api_key", "sk-or-v1-" + strings.Repeat("a", 64)},
		{"sonar_user_token", "squ_" + strings.Repeat("a", 40)},
		{"sonar_project_token", "sqp_" + strings.Repeat("a", 40)},
		{"sonar_global_analysis_token", "sqa_" + strings.Repeat("a", 40)},
		{"pinecone_api_key", "pckey_" + "label_" + strings.Repeat("a", 32)},
		{"supabase_secret_key", "sb_secret_" + strings.Repeat("a", 48)},
		{"tailscale_auth_key", "tskey-auth-" + strings.Repeat("a", 12) + "-" + strings.Repeat("b", 32)},
		{"tailscale_api_access_token", "tskey-api-" + strings.Repeat("a", 12) + "-" + strings.Repeat("b", 32)},
		{"vercel_personal_access_token", "vcp_" + strings.Repeat("a", 24)},
		{"vercel_cli_token", "vck_" + strings.Repeat("a", 24)},
		{"vercel_integration_token", "vci_" + strings.Repeat("a", 24)},
		// Fourth batch — payment processors, AI / data platforms, infra.
		{"razorpay_test_key_id", "rzp_test_" + strings.Repeat("a", 14)},
		{"razorpay_live_key_id", "rzp_live_" + strings.Repeat("a", 14)},
		{"plaid_access_token_sandbox", "access-sandbox-" + strings.Repeat("a", 8) + "-" + strings.Repeat("b", 4) + "-" + strings.Repeat("c", 4) + "-" + strings.Repeat("d", 4) + "-" + strings.Repeat("e", 12)},
		{"plaid_access_token_production", "access-production-" + strings.Repeat("f", 8) + "-" + strings.Repeat("a", 4) + "-" + strings.Repeat("b", 4) + "-" + strings.Repeat("c", 4) + "-" + strings.Repeat("d", 12)},
		{"posthog_personal_api_token", "phx_" + strings.Repeat("a", 43)},
		{"render_api_key", "rnd_" + strings.Repeat("a", 32)},
		{"honeycomb_ingest_key", "hcaik_" + strings.Repeat("a", 58)},
		{"honeycomb_config_key", "hcaic_" + strings.Repeat("a", 58)},
		{"akamai_edgegrid_client_token", "akab-" + strings.Repeat("a", 16) + "-" + strings.Repeat("b", 16)},
		{"adafruit_io_key", "aio_" + strings.Repeat("a", 28)},
		// Fifth batch — GitLab token family beyond glpat- / glptt-,
		// modern AWS Bedrock keys, Heroku v2, Azure AD, OpenShift,
		// Grafana / New Relic / Sentry / Slack / Teams / JFrog refs,
		// and a few PaaS / data tokens.
		{"gitlab_cicd_job_token", "glcbt-" + "abc" + "_" + strings.Repeat("a", 20)},
		{"gitlab_deploy_token", "gldt-" + strings.Repeat("a", 20)},
		{"gitlab_feature_flag_client_token", "glffct-" + strings.Repeat("a", 20)},
		{"gitlab_feed_token", "glft-" + strings.Repeat("a", 20)},
		{"gitlab_kubernetes_agent_token", "glagent-" + strings.Repeat("a", 50)},
		{"gitlab_oauth_app_secret", "gloas-" + strings.Repeat("a", 64)},
		{"gitlab_runner_registration_token", "GR1348941" + strings.Repeat("a", 20)},
		{"gitlab_runner_authentication_token", "glrt-" + strings.Repeat("a", 20)},
		{"gitlab_scim_token", "glsoat-" + strings.Repeat("a", 20)},
		{"gitlab_pat_routable", "glpat-" + strings.Repeat("a", 50) + ".aa1234567"},
		// The body has to decode to a Bedrock envelope: a run of
		// filler after `ABSK` only passes by tripping the Twilio rule.
		{"aws_bedrock_long_lived_key", "AB" + "SK" + base64.StdEncoding.EncodeToString([]byte("BedrockAPIKey-"+strings.Repeat("A", 82)))},
		{"aws_bedrock_short_lived_key", "bedrock-api-key-" + "YmVkcm9jay5hbWF6b25hd3MuY29t" + strings.Repeat("a", 60)},
		{"heroku_api_key_v2", "HRKU-AA" + strings.Repeat("a", 58)},
		{"azure_ad_client_secret", "abc" + "1Q~" + strings.Repeat("a", 33)},
		{"openshift_user_token", "sha256~" + strings.Repeat("a", 43)},
		{"planetscale_oauth_token", "pscale_oauth_" + strings.Repeat("a", 40)},
		{"grafana_cloud_api_token", "glc_" + strings.Repeat("a", 60)},
		{"grafana_service_account_token", "glsa_" + strings.Repeat("a", 32) + "_" + strings.Repeat("f", 8)},
		{"new_relic_insert_key", "NRII-" + strings.Repeat("a", 32)},
		{"sentry_user_token", "sntryu_" + strings.Repeat("a", 64)},
		{"slack_app_level_token", "xapp-1-A" + strings.Repeat("B", 10) + "-" + strings.Repeat("1", 12) + "-" + strings.Repeat("a", 64)},
		{
			"microsoft_teams_webhook",
			"https://example.webhook.office.com/webhookb2/" +
				strings.Repeat("a", 8) + "-" + strings.Repeat("b", 4) + "-" + strings.Repeat("c", 4) + "-" + strings.Repeat("d", 4) + "-" + strings.Repeat("e", 12) +
				"@" +
				strings.Repeat("a", 8) + "-" + strings.Repeat("b", 4) + "-" + strings.Repeat("c", 4) + "-" + strings.Repeat("d", 4) + "-" + strings.Repeat("e", 12) +
				"/IncomingWebhook/" + strings.Repeat("a", 32) + "/" +
				strings.Repeat("a", 8) + "-" + strings.Repeat("b", 4) + "-" + strings.Repeat("c", 4) + "-" + strings.Repeat("d", 4) + "-" + strings.Repeat("e", 12),
		},
		{"jfrog_reference_token", "cmVmd" + strings.Repeat("a", 59)},
		{"infracost_api_token", "ico-" + strings.Repeat("a", 32)},
		{"prefect_api_token", "pnu_" + strings.Repeat("a", 36)},
		{"readme_api_token", "rdme_" + strings.Repeat("a", 70)},
		{"maxmind_license_key", strings.Repeat("a", 6) + "_" + strings.Repeat("b", 29) + "_mmk"},
		{"yandex_cloud_api_key", "AQVN" + strings.Repeat("a", 36)},
		{"sourcegraph_legacy", "sgp_" + strings.Repeat("a", 40)},
		{"sourcegraph_modern", "sgp_" + strings.Repeat("a", 16) + "_" + strings.Repeat("b", 40)},
		{"sourcegraph_local", "sgp_local_" + strings.Repeat("b", 40)},
		{"defined_networking_token", "dnkey-" + strings.Repeat("a", 26) + "-" + strings.Repeat("b", 52)},
		{"scalingo_api_token_us", "tk-us-" + strings.Repeat("a", 48)},
		{"scalingo_api_token_eu", "tk-eu-" + strings.Repeat("a", 48)},
		// Stripe `prod` env tag (added in 2024) for sk_ and rk_.
		{"stripe_secret_prod", "sk_prod_" + strings.Repeat("a", 24)},
		{"stripe_restricted_prod", "rk_prod_" + strings.Repeat("a", 24)},
		// Anthropic admin keys.
		{"anthropic_admin_key", "sk-ant-" + "admin01-" + strings.Repeat("X", 93) + "AA"},
		// 1Password user-side Secret Key (both documented body shapes).
		{"onepassword_secret_key_long", "A3-ABCDEF-GHIJKLMNOPQ-12345-67890-ZYXWV"},
		{"onepassword_secret_key_split", "A3-ABCDEF-GHIJKL-MNOPQ-12345-67890-ZYXWV"},
		// Sixth batch — vendor-anchored contextual rules. Tokens
		// here have no unique prefix; detection requires the vendor
		// word to appear within ~50 chars of an assignment operator.
		{"datadog_contextual", "DATADOG_API_KEY = " + strings.Repeat("a", 40)},
		{"snyk_contextual", `SNYK_TOKEN = "` + "12345678-1234-1234-1234-123456789012" + `"`},
		{"launchdarkly_contextual", `launchdarkly_sdk_key: "` + strings.Repeat("a", 40) + `"`},
		{"cloudflare_api_key_contextual", `cloudflare_api_key=` + strings.Repeat("a", 40)},
		{"cloudflare_global_api_key_contextual", `CLOUDFLARE_GLOBAL_KEY=` + strings.Repeat("f", 37)},
		{"confluent_access_token_contextual", `CONFLUENT_API_KEY=` + strings.Repeat("a", 16)},
		{"confluent_secret_key_contextual", `CONFLUENT_SECRET=` + strings.Repeat("a", 64)},
		{"looker_client_id_contextual", `looker_client_id=` + strings.Repeat("a", 20)},
		{"looker_client_secret_contextual", `looker_client_secret=` + strings.Repeat("a", 24)},
		{"mattermost_contextual", `mattermost_token=` + strings.Repeat("a", 26)},
		{"sumologic_contextual", `SUMO_ACCESS_KEY=` + strings.Repeat("a", 64)},
		{"travisci_contextual", `TRAVIS_TOKEN=` + strings.Repeat("a", 22)},
		{"zendesk_contextual", `zendesk_secret=` + strings.Repeat("a", 40)},
		{"codecov_contextual", `CODECOV_TOKEN=` + strings.Repeat("a", 32)},
		{"algolia_contextual", `algolia_admin_key=` + strings.Repeat("a", 32)},
		{"airtable_contextual", `airtable_api_key=` + strings.Repeat("a", 17)},
		{"sendbird_contextual", `sendbird_token=` + strings.Repeat("a", 40)},
		// Seventh batch — patterns from gitleaks / trufflehog / detect-secrets.
		{"figma_pat", "figd_" + strings.Repeat("a", 40)},
		{"contentful_pat", "CFPAT-" + strings.Repeat("a", 43)},
		{"doppler_service_token", "dp.st." + strings.Repeat("a", 43)},
		{"doppler_cli_token", "dp.ct." + strings.Repeat("a", 43)},
		{"doppler_scim_token", "dp.scim." + strings.Repeat("a", 43)},
		{"doppler_audit_token", "dp.audit." + strings.Repeat("a", 43)},
		{"doppler_service_account_token", "dp.sa." + strings.Repeat("a", 43)},
		{"hubspot_private_app_token_na1", "pat-na1-" + "12345678-1234-1234-1234-123456789012"},
		{"hubspot_private_app_token_eu1", "pat-eu1-" + "abcdef01-2345-6789-abcd-ef0123456789"},
		{"launchdarkly_sdk_key", "sdk-" + "12345678-1234-1234-1234-123456789012"},
		{"braintree_access_token_production", "access_token$production$" + strings.Repeat("a", 16) + "$" + strings.Repeat("f", 32)},
		{"braintree_access_token_sandbox", "access_token$sandbox$" + strings.Repeat("b", 8) + "$" + strings.Repeat("e", 28)},
		{"mysql_conn_string", "mysql://myuser:" + strings.Repeat("s", 24) + "@db.example.com"},
		{"redis_conn_string", "redis://default:" + strings.Repeat("p", 24) + "@redis.example.com:6379"},
		{"redis_conn_string_no_user", "redis://:" + strings.Repeat("p", 24) + "@redis.example.com:6379"},
		{"rediss_conn_string", "rediss://user:" + strings.Repeat("p", 24) + "@redis.example.com:6380"},
		{"amqp_conn_string", "amqp://guest:" + strings.Repeat("p", 24) + "@rabbit.example.com"},
		{"amqps_conn_string", "amqps://user:" + strings.Repeat("p", 24) + "@rabbit.example.com:5671"},
		// Eighth batch — gitleaks parity additions cross-checked
		// against the gitleaks default ruleset.
		{"harness_pat", "pat." + strings.Repeat("a", 22) + "." + strings.Repeat("b", 24) + "." + strings.Repeat("c", 20)},
		{"harness_sat", "sat." + strings.Repeat("a", 22) + "." + strings.Repeat("b", 24) + "." + strings.Repeat("c", 20)},
		{"huggingface_org_token", "api_org_" + strings.Repeat("a", 34)},
		{"settlemint_personal_token", "sm_pat_" + strings.Repeat("a", 16)},
		{"settlemint_application_token", "sm_aat_" + strings.Repeat("a", 16)},
		{"settlemint_service_token", "sm_sat_" + strings.Repeat("a", 16)},
		{"authress_sc", "sc_" + strings.Repeat("a", 10) + "." + strings.Repeat("b", 5) + ".acc_" + strings.Repeat("c", 12) + "." + strings.Repeat("d", 40)},
		{"authress_authress", "authress_" + strings.Repeat("a", 20) + "." + strings.Repeat("b", 6) + ".acc-" + strings.Repeat("c", 16) + "." + strings.Repeat("d", 60)},
		{"okta_access_token", "OKTA_API_TOKEN=00" + strings.Repeat("a", 40)},
		{"trello_access_token", "trello_token=" + strings.Repeat("a", 32)},
		{"cisco_meraki_api_key", "meraki_api_key=" + strings.Repeat("a", 40)},
		{"clickup_personal_token", "pk_1234567_" + strings.Repeat("A", 32)},
		{"alchemy_api_key", "alcht_" + strings.Repeat("a", 30)},
		{"ngrok_auth_token", "NGROK_AUTHTOKEN=2" + strings.Repeat("a", 26) + "_5" + strings.Repeat("b", 20)},
		{"deepseek_api_key", "deepseek_api_key=sk-" + strings.Repeat("a", 32)},
		{"assemblyai_api_key", "assemblyai_token=" + strings.Repeat("a", 32)},
		{"deepgram_api_key", "deepgram_token=" + strings.Repeat("a", 40)},
		{"logzio_shipping_token", "logz_io_token=12345678-1234-1234-1234-1234567890ab"},
		{"etherscan_api_key", "ETHERSCAN_API_KEY=" + strings.Repeat("A", 34)},
		{"moralis_api_key", "moralis_api_key=" + strings.Repeat("a", 64)},
		{"gitlab_incoming_mail_token", "glimt-" + strings.Repeat("a", 25)},
		{"sidekiq_gems_url", "https://cafebabe:deadbeef@gems.contribsys.com/"},
		{"sidekiq_enterprise_url", "http://cafeb4b3:d3adb33f@enterprise.contribsys.com/path"},
		// Ninth batch — patterns cross-checked against the
		// TruffleHog v3 detector catalogue (`pkg/detectors/`).
		{"pinecone_canonical", "pcsk_" + strings.Repeat("a", 6) + "_" + strings.Repeat("b", 63)},
		{"langsmith_personal_token", "lsv2_pt_" + strings.Repeat("a", 32) + "_" + strings.Repeat("b", 10)},
		{"langsmith_service_key", "lsv2_sk_" + strings.Repeat("a", 32) + "_" + strings.Repeat("b", 10)},
		{"nvidia_nim_api_key", "nvapi-" + strings.Repeat("a", 64)},
		{"nightfall_api_key", "NF-" + strings.Repeat("a", 32)},
		{"zapier_webhook", "https://hooks.zapier.com/hooks/catch/" + strings.Repeat("a", 16)},
		{"tines_webhook", "https://my-tenant.tines.com/webhook/" + strings.Repeat("a", 32) + "/" + strings.Repeat("b", 32)},
		{"pubnub_publish_key", "pub-c-12345678-1234-1234-1234-123456789abc"},
		{"pubnub_subscription_key", "sub-c-12345678-1234-1234-1234-123456789abc"},
		{"rootly_api_token", "rootly_" + strings.Repeat("f", 64)},
		{"voiceflow_api_key", "VF.DM." + strings.Repeat("a", 24) + "." + strings.Repeat("b", 16)},
		{"voiceflow_api_key_no_channel", "VF." + strings.Repeat("a", 24) + "." + strings.Repeat("b", 16)},
		{"deno_personal_token", "ddp_" + strings.Repeat("a", 36)},
		{"deno_write_token", "ddw_" + strings.Repeat("a", 36)},
		{"ubidots_token", "BBFF-" + strings.Repeat("a", 30)},
		{"circleci_pat_v2", "CCIPAT_" + strings.Repeat("a", 22) + "_" + strings.Repeat("f", 40)},
		{"endorlabs_api_token", "endr+" + strings.Repeat("a", 16)},
		{"bitbucket_app_password", "ATBB" + strings.Repeat("a", 60)},
		{"stripe_payment_intent_client_secret", "pi_" + strings.Repeat("a", 24) + "_secret_" + strings.Repeat("b", 25)},
		{"trufflehog_enterprise_key", "thog-key-" + strings.Repeat("f", 16)},
		{"trufflehog_enterprise_secret", "thog-secret-" + strings.Repeat("f", 32)},
		{"ramp_api_id", "ramp_id_" + strings.Repeat("a", 40)},
		{"ramp_api_secret", "ramp_sec_" + strings.Repeat("a", 48)},
		{"intra42_secret", "s-s4t2ud-" + strings.Repeat("a", 64)},
		{"intra42_id", "u-s4t2af-" + strings.Repeat("a", 64)},
		{"flutterwave_live_secret", "FLWSECK-" + strings.Repeat("a", 32) + "-X"},
		{"slack_workflow_webhook", "https://hooks.slack.com/workflows/T" + strings.Repeat("A", 10) + "/A" + strings.Repeat("B", 10) + "/" + strings.Repeat("1", 18) + "/" + strings.Repeat("a", 24)},
		{"sourcegraph_cody_key", "slk_" + strings.Repeat("a", 64)},
		{"daytona_api_key", "dtn_" + strings.Repeat("a", 64)},
		{"blaxel_api_key", "bl_" + strings.Repeat("a", 32)},
		// Tenth batch — prefix-anchored vendor tokens.
		{"square_personal_access_token", "sq0atp-" + strings.Repeat("a", 22)},
		{"square_oauth_secret", "sq0csp-" + strings.Repeat("a", 43)},
		{"octopus_deploy_api_key", "API-" + strings.Repeat("A", 26)},
		{"stytch_live_secret", "secret-live-" + strings.Repeat("a", 43) + "="},
		{"stytch_test_secret", "secret-test-" + strings.Repeat("a", 43) + "="},
		// GitHub App stateless installation token (post-2026 rollout).
		// `ghs_` prefix + JWT (header.payload.signature). Built at
		// runtime so the literal token never sits on a single source
		// line.
		{
			"github_app_stateless_token",
			"ghs_" +
				"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
				"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
				"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		},
	}
}

// TestContainsRecognisesKnownTokens: parity guarantee with the
// upstream docker/mcp-gateway/pkg/secretsscan tests. Failing this
// test means we either dropped a rule or broke the keyword pre-filter.
func TestContainsRecognisesKnownTokens(t *testing.T) {
	t.Parallel()

	for _, tc := range knownTokens() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Truef(t, portcullis.Contains(tc.text), "must detect %s", tc.name)
			out := portcullis.Redact(tc.text)
			assert.NotContainsf(t, out, tc.text, "raw secret must be gone after Redact: %q", out)
			assert.Containsf(t, out, portcullis.Marker,
				"redaction marker must appear in %q", out)
			assert.Falsef(t, portcullis.Contains(out),
				"redacted output must no longer trip Contains: %q", out)
		})
	}
}

func TestPIIRedactorsMirrorMemclawValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		value string
	}{
		{"visa", "4111 1111 1111 1111"},
		{"mastercard", "5555-5555-5555-4444"},
		{"amex", "3782 822463 10005"},
		{"iban_gb", "GB82 WEST 1234 5698 7654 32"},
		{"iban_de", "DE89 3704 0044 0532 0130 00"},
		{"ssn_hyphenated", "123-45-6789"},
		{"ssn_spaced", "123 45 6789"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			input := "value=" + tc.value + " end"
			assert.Truef(t, portcullis.Contains(input), "must detect %s", tc.name)
			out := portcullis.Redact(input)
			assert.NotContainsf(t, out, tc.value, "raw PII must be gone after Redact: %q", out)
			assert.Contains(t, out, portcullis.Marker)
		})
	}
}

func TestPIIRedactorsRejectInvalidChecksumsAndRanges(t *testing.T) {
	t.Parallel()

	cases := []string{
		"4111 1111 1111 1112",         // Luhn failure.
		"5111-1111-1111-1111",         // issuer-looking but Luhn failure.
		"GB82 TEST 1234 5698 7654 32", // IBAN mod-97 failure.
		"DE89 ABCD 0044 0532 0130 01", // IBAN mod-97 failure.
		"fc48e0b3fd9f 2026",           // IBAN-shaped, mod-97 passes, FC is not a country.
		"fc48e0b3fd9f\n2026-10-15",    // same, split across a line break.
		"000-45-6789",                 // invalid SSN area.
		"666-45-6789",                 // invalid SSN area.
		"900-45-6789",                 // invalid SSN area.
		"123-00-6789",                 // invalid SSN group.
		"123-45-0000",                 // invalid SSN serial.
	}
	for _, in := range cases {
		assert.Falsef(t, portcullis.Contains(in), "invalid PII shape must not match: %q", in)
		assert.Equalf(t, in, portcullis.Redact(in), "invalid PII shape must pass through: %q", in)
	}
}

// TestRedactCoversWholeIBAN pins where an IBAN starts and ends: it is
// redacted whole in the forms it is written in, and what follows it
// is left alone.
func TestRedactCoversWholeIBAN(t *testing.T) {
	t.Parallel()

	const marker = portcullis.Marker
	cases := []struct {
		name, in, want string
	}{
		{"compact", "GB82WEST12345698765432", marker},
		{"lower_case", "gb82 west 1234 5698 7654 32", marker},
		{"tabs", "GB82\tWEST\t1234\t5698\t7654\t32", marker},
		{"wrapped", "IBAN: GB82 WEST 1234\n5698 7654 32\nnext line", "IBAN: " + marker + "\nnext line"},
		{"wrapped_crlf", "IBAN: GB82 WEST 1234\r\n5698 7654 32\r\nnext line", "IBAN: " + marker + "\r\nnext line"},
		// Norway's 15 characters end on a group of three.
		{"short_last_group", "NO93 8601 1117 947 1234", marker + " 1234"},
		{"then_a_word", "GB82 WEST 1234 5698 7654 32 thanks", marker + " thanks"},
		{"then_a_field", "GB82 WEST 1234 5698 7654 32\tACME Ltd", marker + "\tACME Ltd"},
		{"adjacent_columns", "GB82 WEST 1234 5698 7654 32\tDE89 3704 0044 0532 0130 00", marker + "\t" + marker},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, portcullis.Redact(tc.in))
		})
	}

	for _, in := range []string{
		"GB82 WEST 12\n34 5698 7654 32", // line break inside a group.
		"GB82 WEST 1234 5698 7654 32x",  // runs on into a longer word.
		"xGB82 WEST 1234 5698 7654 32",  // starts inside a word.
	} {
		assert.Equalf(t, in, portcullis.Redact(in), "not an IBAN, must pass through: %q", in)
	}
}

// TestRedactCoversWholeCardNumber pins where a card number ends: at
// the length its issuer uses when more digits follow, and across a
// line break.
func TestRedactCoversWholeCardNumber(t *testing.T) {
	t.Parallel()

	const marker = portcullis.Marker
	cases := []struct {
		name, in, want string
	}{
		{"visa_then_cvv", "4111 1111 1111 1111 123", marker + " 123"},
		{"mastercard_then_expiry_date", "5555555555554444 12/27", marker + " 12/27"},
		{"mastercard_2_series_then_cvv", "2223 0031 2200 3222 123", marker + " 123"},
		{"amex_then_expiry_date", "378282246310005 12/27", marker + " 12/27"},
		{"diners_then_cvv", "3056 9309 0259 04 123", marker + " 123"},
		{"discover_then_cvv", "6500 0000 0000 0002 123", marker + " 123"},
		{"then_next_line_count", "4111 1111 1111 1111\n7 items", marker + "\n7 items"},
		{"wrapped", "card: 4111 1111 1111\n1111\nnext line", "card: " + marker + "\nnext line"},
		{"wrapped_crlf", "card: 4111 1111 1111\r\n1111\r\nnext line", "card: " + marker + "\r\nnext line"},
		{"adjacent_columns", "4111 1111 1111 1111\t5555 5555 5555 4444", marker + "\t" + marker},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, portcullis.Redact(tc.in))
		})
	}

	for _, in := range []string{
		"5555 5555 5555 04 000", // 14 digits pass Luhn, Mastercard has 16.
		"4111111111111111x",     // runs on into a longer word.
		"x4111111111111111",     // starts inside a word.
	} {
		assert.Equalf(t, in, portcullis.Redact(in), "not a card number, must pass through: %q", in)
	}
}

func TestHerokuLegacyAPIKeyMatchesAtStart(t *testing.T) {
	t.Parallel()

	in := `heroku_api_key="01234567-89AB-CDEF-0123-456789ABCDEF"`

	assert.True(t, portcullis.Contains(in))
	out := portcullis.Redact(in)
	assert.Contains(t, out, "heroku_api_key=")
	assert.NotContains(t, out, "01234567-89AB-CDEF-0123-456789ABCDEF")
}

func TestAWSAccessKeyIDPrefixes(t *testing.T) {
	t.Parallel()

	cases := []string{
		"AIDAQAAAAAAAQAAAAAAA",
		"A3TAQAAAAAAAQAAAAAAA",
	}
	for _, token := range cases {
		assert.Truef(t, portcullis.Contains(token), "must detect %s", token)
		assert.Equal(t, portcullis.Marker, portcullis.Redact(token))
	}
}

func TestRedactUsesDeduplicatedLongestSpans(t *testing.T) {
	t.Parallel()

	token := "glpat-" + strings.Repeat("A", 30) + ".abcdefghi"

	assert.True(t, portcullis.Contains(token))
	matches := portcullis.Find(token)
	require.Len(t, matches, 1)
	assert.Equal(t, token, matches[0].Value)
	assert.Equal(t, portcullis.Marker, portcullis.Redact(token))
}

// TestRedactDetectsBareUnquotedSecrets exercises the rules whose
// expressions used to require surrounding `'` / `"` characters
// (copied from upstream Trivy, where the scanner is aimed at JSON /
// YAML config files). The agent's leak vectors are different: tool
// output, CLI shells, and chat content where credentials routinely
// appear unquoted (`echo $NPM_TOKEN`, `vault token lookup`, log
// dumps). Each rule below has a unique-enough prefix to stay
// specific without the quote anchor — this test pins that property
// so a future refactor doesn't accidentally re-introduce the
// quote-only matching.
func TestRedactDetectsBareUnquotedSecrets(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		token string
	}{
		{"npm_access_token_bare", "npm_" + strings.Repeat("a", 36)},
		{"dynatrace_api_token_bare", "dt0c01." + strings.Repeat("a", 24) + "." + strings.Repeat("b", 64)},
		{"doppler_personal_token_bare", "dp.pt." + strings.Repeat("a", 43)},
		{"easypost_production_token_bare", "EZAK" + strings.Repeat("a", 54)},
		{"easypost_test_token_bare", "EZTK" + strings.Repeat("a", 54)},
		{"hashicorp_terraform_token_bare", strings.Repeat("a", 14) + ".atlasv1." + strings.Repeat("b", 64)},
		{"new_relic_user_api_key_bare", "NRAK-" + strings.Repeat("A", 27)},
		{"new_relic_browser_api_token_bare", "NRJS-" + strings.Repeat("a", 19)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// The same value emitted bare (CLI / log) and quoted
			// (config file) must both be redacted.
			for _, in := range []string{tc.token, `"` + tc.token + `"`, `'` + tc.token + `'`} {
				assert.Truef(t, portcullis.Contains(in),
					"must detect %s in %q", tc.name, in)
				out := portcullis.Redact(in)
				assert.NotContainsf(t, out, tc.token,
					"raw secret must be gone after Redact: %q", out)
				assert.Containsf(t, out, portcullis.Marker,
					"redaction marker must appear in %q", out)
			}
		})
	}
}

// TestRedactDoesNotSwallowAdjacentTextAfterSlackRotatingToken pins
// the upper bound on the slack-rotating-token rule. The body class
// overlaps with hostnames / dotted identifiers, so without an upper
// quantifier bound a Slack token followed (without separator) by an
// `api.slack.com`-style URL would silently consume the URL into the
// redaction span. The upper bound of 300 is comfortably above the
// longest observed Slack rotating-token body, so a real secret is
// still fully redacted, but text well past that length stops being
// part of the same match.
func TestRedactDoesNotSwallowAdjacentTextAfterSlackRotatingToken(t *testing.T) {
	t.Parallel()

	// 320 chars is past the {40,300} cap, so the regex must split
	// the input into a redacted prefix and a literal trailing
	// suffix. The trailing dotted hostname is exactly the kind of
	// content that an open-ended quantifier would over-consume.
	token := "xoxe-" + strings.Repeat("a", 320)
	input := token + ".api.slack.com"

	out := portcullis.Redact(input)

	assert.Containsf(t, out, portcullis.Marker,
		"a Slack rotating token must still be redacted: %q", out)
	assert.Containsf(t, out, "api.slack.com",
		"adjacent hostname must NOT be swallowed by the rotating-token regex: %q", out)
}

// TestRedactCoversWholeSlackAccessToken pins the span of the
// slack-access-token rule. Slack tokens are dash-separated and the
// secret is the last segment (`xoxb-<team id>-<bot id>-<secret>`), so
// a match that stops at the first dash leaves the secret in the
// output.
func TestRedactCoversWholeSlackAccessToken(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		token string
	}{
		{"bot", "xoxb-" + strings.Repeat("1", 11) + "-" + strings.Repeat("2", 13) + "-" + strings.Repeat("a", 24)},
		{"user", "xoxp-" + strings.Repeat("1", 11) + "-" + strings.Repeat("2", 13) + "-" + strings.Repeat("3", 13) + "-" + strings.Repeat("f", 32)},
		{"session", "xoxs-" + strings.Repeat("1", 11) + "-" + strings.Repeat("2", 11) + "-" + strings.Repeat("3", 11) + "-" + strings.Repeat("f", 64)},
		{"single_segment", "xoxa-" + strings.Repeat("a", 24)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := "SLACK_TOKEN=" + tc.token + " and the rest of the line"

			assert.Equal(t, "SLACK_TOKEN="+portcullis.Marker+" and the rest of the line", portcullis.Redact(in))
			matches := portcullis.Find(in)
			require.Len(t, matches, 1)
			assert.Equal(t, tc.token, matches[0].Value)
		})
	}

	// The first segment still has to look like an ID, so the
	// placeholder found in every Slack tutorial keeps passing through.
	assert.False(t, portcullis.Contains("xoxb-your-token-here"))
}

// TestSlackAccessTokenStopsAtItsLastSegment: the match must not run
// on into whatever is hyphenated onto a token, least of all into the
// prefix of a second token, which would then go undetected.
func TestSlackAccessTokenStopsAtItsLastSegment(t *testing.T) {
	t.Parallel()

	user := "xoxp-" + strings.Repeat("1", 11) + "-" + strings.Repeat("2", 13) + "-" + strings.Repeat("3", 13) + "-" + strings.Repeat("f", 32)
	bot := "xoxb-" + strings.Repeat("1", 11) + "-" + strings.Repeat("2", 13) + "-" + strings.Repeat("a", 24)
	legacy := "xoxa-" + strings.Repeat("a", 24)

	assert.Equal(t, portcullis.Marker+"-retry-count", portcullis.Redact(user+"-retry-count"))
	assert.Equal(t, portcullis.Marker+"-retry-count", portcullis.Redact(bot+"-retry-count"))

	for _, second := range []string{user, bot, legacy} {
		matches := portcullis.Find(user + "-" + second)
		require.Len(t, matches, 2)
		assert.Equal(t, user, matches[0].Value)
		assert.Equal(t, second, matches[1].Value)
	}
}

// TestRedactCoversGluedSlackAccessTokens: with no separator at all,
// the last segment of a token takes the `xoxb` of the next one. What
// is left of that one must not stay behind in clear.
func TestRedactCoversGluedSlackAccessTokens(t *testing.T) {
	t.Parallel()

	user := "xoxp-" + strings.Repeat("1", 11) + "-" + strings.Repeat("2", 13) + "-" + strings.Repeat("3", 13) + "-" + strings.Repeat("f", 32)
	bot := "xoxb-" + strings.Repeat("1", 11) + "-" + strings.Repeat("2", 13) + "-" + strings.Repeat("a", 24)
	legacy := "xoxa-" + strings.Repeat("b", 24)

	for _, glued := range []string{bot + legacy, legacy + bot, user + bot + legacy, legacy + legacy} {
		assert.Equal(t, "token="+portcullis.Marker+" end", portcullis.Redact("token="+glued+" end"), glued)
		matches := portcullis.Find(glued)
		require.Len(t, matches, 1, glued)
		assert.Equal(t, glued, matches[0].Value)
	}
}

// TestRedactCoversWholeStripeKey pins the body length of the Stripe
// secret and restricted key rules. Current keys (`sk_live_51…`) carry
// a 99-character body, so a lower cap leaves the tail of the key in
// the output.
func TestRedactCoversWholeStripeKey(t *testing.T) {
	t.Parallel()

	for _, prefix := range []string{"sk_live_", "sk_test_", "sk_prod_", "rk_live_", "rk_test_", "rk_prod_"} {
		t.Run(prefix, func(t *testing.T) {
			t.Parallel()

			key := prefix + "51" + strings.Repeat("aB3", 32) + "x"
			in := "STRIPE_KEY=" + key + " and the rest of the line"

			assert.Equal(t, "STRIPE_KEY="+portcullis.Marker+" and the rest of the line", portcullis.Redact(in))
			matches := portcullis.Find(in)
			require.Len(t, matches, 1)
			assert.Equal(t, key, matches[0].Value)
		})
	}
}

// TestRedactCoversGluedStripeKeys: with no separator between two
// keys, the body of the first takes the `sk` / `rk` of the second.
// What is left of the second key must not stay behind in clear.
func TestRedactCoversGluedStripeKeys(t *testing.T) {
	t.Parallel()

	for _, prefixes := range [][2]string{
		{"sk_live_", "sk_live_"},
		{"sk_live_", "rk_test_"},
		{"rk_prod_", "sk_test_"},
	} {
		// 247 is the body ceiling: just under it, the first body has
		// room for only part of the next prefix.
		for _, bodyLen := range []int{24, 32, 99, 245, 246, 247} {
			glued := prefixes[0] + strings.Repeat("a", bodyLen) +
				prefixes[1] + strings.Repeat("b", bodyLen) +
				prefixes[0] + strings.Repeat("c", bodyLen)

			assert.Equal(t, "key="+portcullis.Marker+" end", portcullis.Redact("key="+glued+" end"), glued)
			matches := portcullis.Find(glued)
			require.Len(t, matches, 1, glued)
			assert.Equal(t, glued, matches[0].Value)
		}
	}

	// Only another key carries the match on. An environment-looking
	// suffix is not one.
	key := "sk_live_" + strings.Repeat("a", 24)
	assert.Equal(t, portcullis.Marker+"_prod_environment", portcullis.Redact(key+"_prod_environment"))
}

// TestRedactDoesNotSwallowAdjacentTextAfterPrefixedTokens pins the
// upper bounds of the rules whose bodies share a character class
// with arbitrary trailing text. Without an explicit ceiling on the
// body quantifier, a token directly abutting alphanumeric content
// would have all of the trailing text silently consumed into the
// redaction span. Each subtest below uses a suffix long enough to
// overflow the rule's body cap and asserts that the overflow is
// preserved — i.e. an upper bound exists and is enforced. (Short
// alphanumeric identifiers concatenated to a token without any
// separator may still be consumed up to the cap; the realistic leak
// vector is rare in practice and the alternative — leaving secrets
// partially redacted — is worse.)
func TestRedactDoesNotSwallowAdjacentTextAfterPrefixedTokens(t *testing.T) {
	t.Parallel()

	// Each token below is intentionally longer than the rule's
	// upper bound so the regex must split the input into a redacted
	// prefix and a literal trailing suffix. The marker `STOPHERE` is
	// alphanumeric (so it would be consumed by an unbounded quantifier)
	// but is positioned past the body cap to confirm the cap is real.
	cases := []struct {
		name  string
		token string
	}{
		// Body cap 80 — use 90 chars to overflow.
		{"vercel_personal", "vcp_" + strings.Repeat("a", 90)},
		{"vercel_cli", "vck_" + strings.Repeat("b", 90)},
		{"vercel_integration", "vci_" + strings.Repeat("c", 90)},
		// Supabase body cap 80 — use 90 chars.
		{"supabase_secret", "sb_secret_" + strings.Repeat("d", 90)},
		// Render body cap 80 — use 90 chars.
		{"render_api_key", "rnd_" + strings.Repeat("e", 90)},
		// 1Password body cap 1000 — use 1100 chars.
		{"onepassword_service_account", "ops_eyJ" + strings.Repeat("f", 1100)},
		// Pinecone second segment cap 80 — use 90 chars.
		{"pinecone_api_key", "pckey_label_" + strings.Repeat("g", 90)},
		// Tailscale second segment cap 80 — use 90 chars.
		{"tailscale_auth_key", "tskey-auth-" + strings.Repeat("h", 12) + "-" + strings.Repeat("i", 90)},
		{"tailscale_api_token", "tskey-api-" + strings.Repeat("j", 12) + "-" + strings.Repeat("k", 90)},
	}
	const suffix = " and the rest of the line"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			input := tc.token + suffix
			out := portcullis.Redact(input)

			assert.Containsf(t, out, portcullis.Marker,
				"%s must still be redacted: %q", tc.name, out)
			assert.Containsf(t, out, suffix,
				"adjacent text past the body cap must NOT be swallowed by %s: %q",
				tc.name, out)
		})
	}
}

// TestREADMEExample checks the inputs and results shown at the top of
// the README, the first thing a new user pastes. It once kept showing
// a GitHub token that the checksum validator had stopped accepting.
func TestREADMEExample(t *testing.T) {
	t.Parallel()

	const (
		in      = "Run this with AWS_ACCESS_KEY_ID=AKIARZPUZDIKQEXAMPLE please."
		out     = "Run this with AWS_ACCESS_KEY_ID=[REDACTED] please."
		clean   = "not a secret"
		leaking = "AWS_ACCESS_KEY_ID=AKIARZPUZDIKQEXAMPLE"
	)
	readme, err := os.ReadFile("README.md")
	require.NoError(t, err)
	for _, literal := range []string{in, out, clean, leaking} {
		if quoted := strconv.Quote(literal); !strings.Contains(string(readme), quoted) {
			t.Fatalf("README.md no longer shows %s: update this test along with it", quoted)
		}
	}

	assert.Equal(t, out, portcullis.Redact(in))
	assert.False(t, portcullis.Contains(clean))
	assert.True(t, portcullis.Contains(leaking))
}

// TestContainsIgnoresHarmlessText: pure digit strings, plain English,
// and the empty string must never trip detection.
func TestContainsIgnoresHarmlessText(t *testing.T) {
	t.Parallel()

	cases := []string{
		"",
		"1234567890",
		"hello world",
		"please summarise the README",
		// "key" is a keyword for aws-secret-access-key, but the regex
		// requires a 40-char base64-ish span next to "aws_*key=" so a
		// bare mention must not trip detection.
		"the api key is documented in README",
	}
	for _, in := range cases {
		assert.Falsef(t, portcullis.Contains(in), "must not flag %q", in)
	}
}

// TestRedactReplacesSecretSpan: the secret material is replaced by
// [portcullis.Marker] while the surrounding text (including the
// keyword that triggered the match) is preserved. We don't assert
// the exact match boundary because the rule's leading-context group
// may consume the preceding space — only the secret value must
// disappear.
func TestRedactReplacesSecretSpan(t *testing.T) {
	t.Parallel()

	const ghp = "ghp_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + "0uCPlr"
	in := "Run this with token=" + ghp + " and you're set"

	out := portcullis.Redact(in)

	assert.Containsf(t, out, portcullis.Marker, "redaction marker must appear: %q", out)
	assert.NotContainsf(t, out, ghp, "raw secret must be gone: %q", out)
	assert.Contains(t, out, "Run this with token=", "non-secret prefix preserved")
	assert.Contains(t, out, "and you're set", "non-secret suffix preserved")
}

// TestRedactIsIdempotent: passing already-redacted text through
// Redact again leaves it untouched.
func TestRedactIsIdempotent(t *testing.T) {
	t.Parallel()

	once := portcullis.Redact("dckr_pat_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAA in logs")
	twice := portcullis.Redact(once)

	assert.Equal(t, once, twice)
	assert.False(t, portcullis.Contains(once),
		"redacted output must no longer trip Contains")
}

// TestRedactPreservesNonMatchingText: text without secrets must pass
// through untouched (catches a regression where a too-broad rule
// inserts a marker into innocent content).
func TestRedactPreservesNonMatchingText(t *testing.T) {
	t.Parallel()

	cases := []string{
		"",
		"1234567890",
		"please refactor the helper into its own file",
	}
	for _, in := range cases {
		assert.Equalf(t, in, portcullis.Redact(in), "must not modify %q", in)
	}
}

// TestRedactHandlesMultipleSecretsInOneInput: two distinct secrets in
// the same string must both be replaced, and nothing in between
// should leak out (regression test for the cursor-rebuild loop).
func TestRedactHandlesMultipleSecretsInOneInput(t *testing.T) {
	t.Parallel()

	const a = "ghp_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + "0uCPlr"
	const b = "ghp_" + "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" + "1rpRcy"
	in := "first " + a + " and second " + b + " end"

	out := portcullis.Redact(in)

	require.NotContains(t, out, a)
	require.NotContains(t, out, b)
	assert.Equal(t, 2, strings.Count(out, portcullis.Marker),
		"both secrets must be redacted: %q", out)
	assert.Contains(t, out, "first ")
	assert.Contains(t, out, " and second ")
	assert.Contains(t, out, " end")
}

// TestMarkerIsNotASecret locks in the safety property that makes
// [portcullis.Redact] idempotent and the keyword pre-filter hoist in
// [portcullis.Redact] sound: the literal Marker must not match any
// detection rule. If a future rule were added whose keyword overlapped
// "[REDACTED]", redaction would either recurse forever or amplify the
// marker on every pass, and any downstream pipeline that calls Redact
// twice would silently corrupt content.
func TestMarkerIsNotASecret(t *testing.T) {
	t.Parallel()

	assert.False(t, portcullis.Contains(portcullis.Marker),
		"the redaction marker must not match any rule")
	assert.Equal(t, portcullis.Marker,
		portcullis.Redact(portcullis.Marker),
		"redacting the marker must be a no-op")

	// Embedded in arbitrary surrounding text the marker still must not
	// match — some rules only fire mid-string after a non-word boundary.
	assert.Equal(t, "prefix "+portcullis.Marker+" suffix",
		portcullis.Redact("prefix "+portcullis.Marker+" suffix"))
}

// TestMarkerInSecretPositionIsNotASecret covers the rules whose secret
// class is broad enough to match the marker itself, such as the
// password of a connection string. Reporting it would make every
// already-redacted connection string look like a leak.
func TestMarkerInSecretPositionIsNotASecret(t *testing.T) {
	t.Parallel()

	redacted := "redis://:" + portcullis.Marker + "@cache.example.com:6379"

	assert.False(t, portcullis.Contains(redacted))
	assert.Empty(t, portcullis.Find(redacted))
	assert.Equal(t, redacted, portcullis.Redact(redacted))

	// A real secret is still reported: one that another rule finds
	// next to the marker, one that the same rule finds after it, and
	// one wrapped around it.
	pat := "dckr_pat_" + strings.Repeat("A", 27)
	matches := portcullis.Find(redacted + " " + pat)
	require.Len(t, matches, 1)
	assert.Equal(t, pat, matches[0].Value)
	assert.True(t, portcullis.Contains(redacted+" "+pat))

	matches = portcullis.Find(redacted + " " + redacted + " redis://:hunter2hunter2@replica.example.com:6379")
	require.Len(t, matches, 1)
	assert.Equal(t, "hunter2hunter2", matches[0].Value)
	assert.True(t, portcullis.Contains(redacted+" "+redacted+" redis://:hunter2hunter2@replica.example.com:6379"))

	assert.True(t, portcullis.Contains("redis://:hunter2"+portcullis.Marker+"@cache.example.com:6379"))
}

// TestRedactDetectsSecretsAcrossWordBoundaries exercises the change
// that dropped the leading and trailing word-boundary anchors from
// the rule expressions. Before the change, only secrets that stood
// next to whitespace, punctuation, or the start/end of the input were
// detected; values pasted directly into a larger token ("FOO=ghp_…"
// without the trailing space, "BEFOREghp_…AFTER") leaked through.
// Each subtest pins one of those previously-leaking shapes — the
// exact same secret value embedded in different contexts must always
// be redacted out.
func TestRedactDetectsSecretsAcrossWordBoundaries(t *testing.T) {
	t.Parallel()

	// Split the literal secret values across string concatenation so
	// the verbatim token never appears on a single source line; that
	// keeps secret-scanners (including ours) happy on the test file
	// itself while still exercising the real ruleset.
	ghp := "ghp_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + "0uCPlr"
	awsAccessKey := "AKIA" + "RZPUZDIKQEXAMPLE"
	dockerPAT := "dckr_pat_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAA"

	cases := []struct {
		name   string
		secret string
		input  string
	}{
		{"github-pat alone", ghp, ghp},
		{"github-pat with leading alphanumerics", ghp, "BEFORE" + ghp},
		{"github-pat with trailing alphanumerics", ghp, ghp + "AFTER"},
		{"github-pat embedded in a larger token", ghp, "BEFORE" + ghp + "AFTER"},
		{"github-pat after KEY=", ghp, "KEY=" + ghp},
		{"github-pat after KEY= and inline word", ghp, "KEY=" + ghp + "AFTER"},
		{"aws-access-key alone", awsAccessKey, awsAccessKey},
		{"aws-access-key with leading alphanumerics", awsAccessKey, "BEFORE" + awsAccessKey},
		{"aws-access-key with trailing alphanumerics", awsAccessKey, awsAccessKey + "AFTER"},
		{"aws-access-key embedded in a larger token", awsAccessKey, "BEFORE" + awsAccessKey + "AFTER"},
		{"docker-pat with leading alphanumerics", dockerPAT, "BEFORE" + dockerPAT},
		{"docker-pat embedded in a larger token", dockerPAT, "BEFORE" + dockerPAT + "AFTER"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Truef(t, portcullis.Contains(tc.input),
				"must detect secret in %q", tc.input)
			out := portcullis.Redact(tc.input)
			assert.NotContainsf(t, out, tc.secret,
				"raw secret must be gone after Redact: %q", out)
			assert.Containsf(t, out, portcullis.Marker,
				"redaction marker must appear in %q", out)
		})
	}
}

// TestFindDeduplicatesOverlappingMatches: when two rules flag
// overlapping spans (e.g. a Grafana legacy `eyJrIjoi…` token whose
// suffix also matches the generic JWT shape), Find keeps the
// leftmost-longest span and drops the contained one so each
// underlying secret is reported once.
func TestFindDeduplicatesOverlappingMatches(t *testing.T) {
	t.Parallel()

	// Grafana legacy api-key body that *also* parses as a JWT — the
	// two rules would otherwise both fire on the same span.
	in := "eyJrIjoi" + strings.Repeat("A", 80) + ".eyJzdWIiOiJ0ZXN0In0." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	matches := portcullis.Find(in)
	require.Len(t, matches, 1, "overlapping rules must collapse to one match: %v", matches)
	assert.Equal(t, 0, matches[0].Start)
	assert.Equal(t, "eyJrIjoi"+strings.Repeat("A", 80), matches[0].Value)
}

// TestFindKeepsDistinctSecrets: two non-overlapping secrets in the
// same input must both be reported, in left-to-right order.
func TestFindKeepsDistinctSecrets(t *testing.T) {
	t.Parallel()

	a := "ghp_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + "0uCPlr"
	b := "dckr_pat_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAA"
	in := "first " + a + " then " + b

	matches := portcullis.Find(in)
	require.Len(t, matches, 2)
	assert.Equal(t, a, matches[0].Value)
	assert.Equal(t, b, matches[1].Value)
	assert.Less(t, matches[0].Start, matches[1].Start, "matches must be in left-to-right order")
}

func TestGitHubTokensRequireChecksum(t *testing.T) {
	t.Parallel()

	cases := []string{
		"ghp_" + strings.Repeat("a", 36),
		"gho_" + strings.Repeat("a", 36),
		"ghu_" + strings.Repeat("a", 36),
		"ghs_" + strings.Repeat("a", 36),
		"ghr_" + strings.Repeat("a", 36),
		"github_pat_" + strings.Repeat("a", 22) + "_" + strings.Repeat("b", 59),
	}
	for _, token := range cases {
		assert.Falsef(t, portcullis.Contains(token), "invalid checksum must not match: %q", token)
		assert.Equalf(t, token, portcullis.Redact(token), "invalid checksum must pass through: %q", token)
	}
}

func TestGitHubStatelessTokenRequiresValidJWT(t *testing.T) {
	t.Parallel()

	// `ghs_eyXXX.eyYYY.ZZZ`-shaped string with non-JSON segments.
	// The regex matches but the validator rejects, so the value must
	// pass through untouched.
	in := "ghs_eyAAAAAAAAAA.eyBBBBBBBBBB.CCCCCCCCCC"

	assert.False(t, portcullis.Contains(in))
	assert.Equal(t, in, portcullis.Redact(in))
}

func TestGitHubPlaceholderFalsePositive(t *testing.T) {
	t.Parallel()

	in := "ghp_${OPENFGA_DATASTORE_PASSWORD}"

	assert.False(t, portcullis.Contains(in))
	assert.Equal(t, in, portcullis.Redact(in))
}

func TestStructuredSecretsMustDecode(t *testing.T) {
	t.Parallel()

	cases := []string{
		"DefaultEndpointsProtocol=https;AccountName=mystorage;AccountKey=" + strings.Repeat("YWFh", 21) + "YWE=",
		".dockerconfigjson: eyJub3QiOiJkb2NrZXIgY29uZmlnIn0=",
	}
	for _, in := range cases {
		assert.False(t, portcullis.Contains(in))
		assert.Equal(t, in, portcullis.Redact(in))
	}
}

func TestDiscordWebhooksRequirePlausibleSnowflake(t *testing.T) {
	t.Parallel()

	in := "https://discord.com/api/webhooks/18446744073709551615/" + strings.Repeat("a", 60)

	assert.False(t, portcullis.Contains(in))
	assert.Equal(t, in, portcullis.Redact(in))
}

func TestAgeSecretKeysRequireValidBech32Checksum(t *testing.T) {
	t.Parallel()

	in := "AGE-SECRET-KEY-1" + strings.Repeat("Q", 58)

	assert.False(t, portcullis.Contains(in))
	assert.Equal(t, in, portcullis.Redact(in))
}

func TestCloudflareAPIRuleRejectsSlugs(t *testing.T) {
	t.Parallel()

	in := "'cloudflare-digital-experience-monitoring',"

	assert.False(t, portcullis.Contains(in))
	assert.Equal(t, in, portcullis.Redact(in))
}

func TestAWSBedrockKeysMustDecodeToBedrockEnvelope(t *testing.T) {
	t.Parallel()

	in := "ABSKMCAk4WokBQ6h5EXDyutr1m9t94xbtTJMWt5nOd3Y3Tz073NzSuLWZM+9r88xzL5mXR76ZKv/o4KfM5wkB1qb9Habfw4+Zhs3a2GvuvLe3qdOghel0R7dUev0mt5pNm7eaVu1ut9cOePRJsy4hAHGtbEc+kR2nVAw+odag5/vmlXeW2ONfliLgMgExNu+r+SGBpiiKoig+AncpLRJwtJg990KlOXAh8YaNrG/YY5wVBeGFSk4MUINwYkDlNAfuoqCUIVSwav0OR7Bl"

	assert.False(t, portcullis.Contains(in))
	assert.Equal(t, in, portcullis.Redact(in))
}

func TestJWTsMustBeJSONAndSigned(t *testing.T) {
	t.Parallel()

	unsigned := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." +
		"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	assert.False(t, portcullis.Contains(unsigned))
	assert.Equal(t, unsigned, portcullis.Redact(unsigned))
}

func TestAWSAccessKeyIDsMustEncodePlausibleAccountID(t *testing.T) {
	t.Parallel()

	invalid := "AKIAIOSFODNN7EXAMPLE"
	assert.False(t, portcullis.Contains(invalid))
	assert.Equal(t, invalid, portcullis.Redact(invalid))
}

// TestConnectionStringRulesIgnoreTemplatePlaceholders pins the
// no-fire behaviour of the URI password rules (mongodb / postgres /
// mysql / redis / rediss / amqp / amqps) when the password segment
// is an unresolved templating placeholder — `${VAR}`, `{{ .Pass }}`,
// `<password>`, `%PASS%`, or a bare `$VAR` reference. CI / Helm /
// Kustomize emit those into committed config files all the time;
// they aren't real passwords and shouldn't be flagged.
func TestConnectionStringRulesIgnoreTemplatePlaceholders(t *testing.T) {
	t.Parallel()

	schemes := []string{
		"postgres://user:",
		"postgresql://user:",
		"mongodb://user:",
		"mongodb+srv://user:",
		"mysql://user:",
		"redis://user:",
		"rediss://user:",
		"amqp://user:",
		"amqps://user:",
	}
	placeholders := []string{
		"${PASSWORD}",
		"${OPENFGA_DATASTORE_PASSWORD}",
		"{{ .Values.password }}",
		"<password>",
		"%PASS%",
		"$PASSWORD",
	}
	for _, scheme := range schemes {
		for _, ph := range placeholders {
			in := scheme + ph + "@host.example.com/db"
			assert.Falsef(t, portcullis.Contains(in),
				"templated placeholder must not match: %q", in)
			assert.Equalf(t, in, portcullis.Redact(in),
				"templated placeholder must pass through unchanged: %q", in)
		}
	}
}

// TestCaseSensitiveRulesIgnoreLowercaseLookalikes pins the AC
// post-filter that makes the case-sensitive rule flag work. Each
// case below contains the *case-folded* version of a CS rule's
// keyword inside an otherwise-secret-shaped payload, plus enough
// noise to make the body length match the rule. The AC pre-filter
// matches via case-fold (and would, before this change, run the
// regex), but the post-filter requires the keyword's exact case in
// the original input. Without the post-filter the regex would
// either run for nothing (CPU waste) or, worse, match if the body
// shape happened to satisfy the rule despite the wrong-case
// keyword.
func TestCaseSensitiveRulesIgnoreLowercaseLookalikes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		text string
	}{
		// Discord bot token: kw `MT`/`ND`/`OD`. The lowercased
		// versions are common English bigrams; before the post-filter
		// they tripped the regex on ~30% of plain text files.
		{"discord_lowercase_mt", "the format meets the requirement and the test passes"},
		{"discord_lowercase_nd", "send and the rest of the line is unrelated"},
		{"discord_lowercase_od", "food code modules wood"},
		// Twilio: kw `SK`. Lowercase `sk` is in `desk`, `ask`, `risk`…
		{"twilio_lowercase_sk", "the desk asked the risk team for the report"},
		// New Relic browser: kw `NRJS-`. Folded form `nrjs-` should not fire.
		{"new_relic_browser_lowercase", "nrjs-" + strings.Repeat("a", 19)},
		// Google API key: kw `AIza`. Folded form `aiza` should not fire.
		{"google_api_key_lowercase", "aiza" + strings.Repeat("a", 35)},
		// Telegram bot: kw `:AA`. Lowercase `:aa` would match plain text.
		{"telegram_lowercase", strings.Repeat("1", 10) + ":aa" + strings.Repeat("a", 33)},
		// Fly.io macaroon: kw `FlyV1 fm2_`. Lowercase variant common
		// in normal text.
		{"flyio_lowercase", "flyv1 fm2_" + strings.Repeat("a", 80)},
		// Octopus Deploy: kw `API-`. Lowercase `api-` is everywhere in
		// prose and identifiers.
		{"octopus_lowercase", "api-" + strings.Repeat("A", 26)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Falsef(t, portcullis.Contains(tc.text),
				"case-folded keyword must not fire CS rule on %q", tc.text)
			assert.Equalf(t, tc.text, portcullis.Redact(tc.text),
				"text must pass through unchanged: %q", tc.text)
		})
	}
}

// TestFindBytesMatchesFind pins the contract that the []byte and
// string entry points return identical matches. FindBytes avoids the
// string(b) copy by aliasing the slice; the value of each Match.Value
// must be byte-for-byte equal to what Find returns for the same input.
func TestFindBytesMatchesFind(t *testing.T) {
	t.Parallel()

	in := "prefix ghp_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + "0uCPlr" + " mid dckr_pat_" +
		"AAAAAAAAAAAAAAAAAAAAAAAAAAA" + " suffix"

	assert.Equal(t, portcullis.Find(in), portcullis.FindBytes([]byte(in)))
}

// TestFindBytesEmptyInputs: nil and empty slices must return nil
// without dereferencing the slice header.
func TestFindBytesEmptyInputs(t *testing.T) {
	t.Parallel()

	assert.Nil(t, portcullis.FindBytes(nil))
	assert.Nil(t, portcullis.FindBytes([]byte{}))
}

// TestContainsBytesMatchesContains pins the parity of the []byte
// and string Contains entry points across both detection and
// negative cases.
func TestContainsBytesMatchesContains(t *testing.T) {
	t.Parallel()

	cases := []string{
		"",
		"hello world",
		"ghp_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + "0uCPlr",
	}
	for _, in := range cases {
		assert.Equalf(t, portcullis.Contains(in), portcullis.ContainsBytes([]byte(in)),
			"parity must hold for %q", in)
	}
}

// TestRedactScalesLinearly is a guard-rail against accidentally
// reintroducing a quadratic algorithm when iterating on Redact
// (e.g. retrying every rule from each character offset). With the
// keyword pre-filter and Go's RE2-based regexp engine the cost is
// O(len(text) · len(rules)), so doubling the input must roughly
// double the wall time — not quadruple it. We deliberately check a
// generous ceiling (8×) to stay reliable under noisy CI; a true
// quadratic regression on a 16× size delta would blow well past it.
func TestRedactScalesLinearly(t *testing.T) {
	t.Parallel()

	// Warm caches (rule compilation, regex DFA) so the first sample
	// doesn't pay a one-time tax that skews the ratio.
	_ = portcullis.Redact("warmup")

	measure := func(text string) time.Duration {
		const iters = 50
		start := time.Now()
		for range iters {
			_ = portcullis.Redact(text)
		}
		return time.Since(start) / iters
	}

	// Realistic cleanish payload: prose with a couple of secret-like
	// keywords sprinkled in so the keyword pre-filter sometimes lets
	// rules through to their regex.
	unit := "the quick brown fox key=" + "abcdefghijklmnop" +
		" jumps over the lazy dog with token=" + "ghp_xxx" + ". "
	small := strings.Repeat(unit, 64)
	large := strings.Repeat(unit, 1024) // 16× small

	dSmall := measure(small)
	dLarge := measure(large)

	// Allow up to 128× — quadratic would be ~256× on a 16× delta and
	// the headroom keeps the test stable when the host is loaded.
	const growthCeiling = 128
	if dSmall == 0 {
		t.Skip("clock too coarse to measure small input")
	}
	ratio := float64(dLarge) / float64(dSmall)
	assert.Lessf(t, ratio, float64(growthCeiling),
		"Redact must not be quadratic: 16× input took %.1f× the time (small=%v, large=%v)",
		ratio, dSmall, dLarge)
}

// TestRulesScaleLinearly is the catalogue-wide counterpart of
// [TestRedactScalesLinearly]. It repeats every fixture of
// [knownTokens] in the arrangements most likely to send a rule back
// over input it has already read, and expects the cost to follow the
// size. That takes the better part of a minute, so the sweep only
// runs on request:
//
//	PORTCULLIS_SCALING=1 go test -run '^TestRulesScaleLinearly$' .
func TestRulesScaleLinearly(t *testing.T) {
	if os.Getenv("PORTCULLIS_SCALING") == "" {
		t.Skip("set PORTCULLIS_SCALING=1 to run the catalogue-wide scaling sweep")
	}

	fill := func(unit string, size int) string {
		return strings.Repeat(unit, size/len(unit)+1)[:size]
	}
	arrangements := []struct {
		name  string
		build func(token string, size int) string
	}{
		{"one per line", func(token string, size int) string { return fill(token+"\n", size) }},
		{"glued together", fill},
		{"cut short, one per line", func(token string, size int) string { return fill(token[:2*len(token)/3]+"\n", size) }},
		{"cut short, glued together", func(token string, size int) string { return fill(token[:len(token)/2], size) }},
		{"glued together after a cut one", func(token string, size int) string { return token[:len(token)/2] + fill(token, size) }},
		{"ahead of a long run", func(token string, size int) string { return token + fill(token[len(token)-1:], size) }},
		{"behind a long run", func(token string, size int) string { return fill(token[:1], size) + token }},
	}
	measure := func(text string) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range 3 {
			start := time.Now()
			_ = portcullis.Find(text)
			best = min(best, time.Since(start))
		}
		return best
	}

	// 8× apart, and both past the length under which regexp matches
	// short inputs another way.
	const small, large = 32 << 10, 256 << 10
	// Linear is 8× and quadratic 64×.
	const growthCeiling = 24

	for _, tc := range knownTokens() {
		for _, a := range arrangements {
			dSmall, dLarge := measure(a.build(tc.text, small)), measure(a.build(tc.text, large))
			if dSmall == 0 {
				t.Skip("clock too coarse to measure small input")
			}
			ratio := float64(dLarge) / float64(dSmall)
			assert.Lessf(t, ratio, float64(growthCeiling),
				"%s, %s: 8× input took %.1f× the time (small=%v, large=%v)",
				tc.name, a.name, ratio, dSmall, dLarge)
		}
	}
}
