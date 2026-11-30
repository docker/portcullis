package portcullis

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// bedrockKey builds a fake AWS Bedrock long-lived key fixture at runtime so
// the literal token never appears in source (GitHub push protection trips on it).
func bedrockKey() string {
	return "AB" + "SK" + base64.StdEncoding.EncodeToString([]byte("BedrockAPIKey-"+strings.Repeat("A", 82)))
}

func TestValidGitHubChecksum(t *testing.T) {
	t.Parallel()

	cases := []string{
		"ghp_" + strings.Repeat("A", 30) + "0uCPlr",
		"gho_" + strings.Repeat("B", 30) + "1rpRcy",
		"ghu_" + strings.Repeat("C", 30) + "48bxyY",
		"ghs_" + strings.Repeat("D", 30) + "3g9sWQ",
		"ghr_" + strings.Repeat("E", 30) + "1PNQIq",
		"github_pat_" + strings.Repeat("a", 22) + "_" + strings.Repeat("b", 53) + "0pRc4Z",
		// Real-world shape (synthetic body): the prefix is not part of
		// the CRC32. Split across concatenation so the literal token
		// never appears on a single source line (GitHub push protection
		// would otherwise reject it).
		"ghp_" + "PortcullisTestFixtureAaBbCcDdE" + "2xjo94",
	}

	for _, token := range cases {
		assert.Truef(t, validGitHubChecksum(token), "%q should have a valid checksum", token)
	}
}

func TestInvalidGitHubChecksum(t *testing.T) {
	t.Parallel()

	assert.False(t, validGitHubChecksum("ghp_"+strings.Repeat("a", 36)))
	assert.False(t, validGitHubChecksum("github_pat_"+strings.Repeat("a", 22)+"_"+strings.Repeat("b", 59)))
	assert.False(t, validGitHubChecksum("ghp_"+strings.Repeat("A", 30)+"1yBYBE")) // legacy fixture using prefix-included CRC32
	assert.False(t, validGitHubChecksum("nope_"+strings.Repeat("A", 30)+"0uCPlr"))
	assert.False(t, validGitHubChecksum("ghp_short"))
}

func TestValidGitHubStatelessToken(t *testing.T) {
	t.Parallel()

	token := "ghs_eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
		"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	assert.True(t, validGitHubStatelessToken(token))
}

func TestInvalidGitHubStatelessToken(t *testing.T) {
	t.Parallel()

	// Missing prefix.
	assert.False(t, validGitHubStatelessToken("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"))
	// Unsigned JWT (alg=none) — must be rejected by the inner validJWT.
	unsigned := "ghs_eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." +
		"eyJzdWIiOiIxMjM0NTY3ODkwIn0." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	assert.False(t, validGitHubStatelessToken(unsigned))
	// Not a JWT (header / payload aren't JSON).
	assert.False(t, validGitHubStatelessToken("ghs_eyAAAAAAAAAA.eyBBBBBBBBBB.CCCCCCCCCC"))
}

func TestValidJWT(t *testing.T) {
	t.Parallel()

	token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
		"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	assert.True(t, validJWT(token))
}

func TestInvalidJWT(t *testing.T) {
	t.Parallel()

	unsigned := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." +
		"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	assert.False(t, validJWT(unsigned))
	assert.False(t, validJWT("eyJhbGciOiJIUzI1NiJ9.not-json.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"))
	assert.False(t, validJWT("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."))
}

func TestValidAgeSecretKey(t *testing.T) {
	t.Parallel()

	assert.True(t, validAgeSecretKey("AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ8H00W3"))
}

func TestInvalidAgeSecretKey(t *testing.T) {
	t.Parallel()

	assert.False(t, validAgeSecretKey("AGE-SECRET-KEY-1"+strings.Repeat("Q", 58)))
	assert.False(t, validAgeSecretKey("age-secret-key-1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8h00w3"))
}

func TestValidDiscordWebhookURL(t *testing.T) {
	t.Parallel()

	assert.True(t, validDiscordWebhookURL("https://discord.com/api/webhooks/1174109840998400000/"+strings.Repeat("a", 60)))
	assert.True(t, validDiscordWebhookURL("https://discordapp.com/api/webhooks/1174109840998400000/"+strings.Repeat("a", 60)))
}

func TestInvalidDiscordWebhookURL(t *testing.T) {
	t.Parallel()

	assert.False(t, validDiscordWebhookURL("https://discord.com/api/webhooks/18446744073709551615/"+strings.Repeat("a", 60)))
	assert.False(t, validDiscordWebhookURL("https://discord.com/api/webhooks/not-a-number/"+strings.Repeat("a", 60)))
}

func TestValidAzureStorageAccountKey(t *testing.T) {
	t.Parallel()

	assert.True(t, validAzureStorageAccountKey(strings.Repeat("YWFh", 21)+"YQ=="))
}

func TestInvalidAzureStorageAccountKey(t *testing.T) {
	t.Parallel()

	assert.False(t, validAzureStorageAccountKey(strings.Repeat("YWFh", 21)+"YWE="))
	assert.False(t, validAzureStorageAccountKey("not-base64"))
}

func TestValidDockerConfigSecret(t *testing.T) {
	t.Parallel()

	assert.True(t, validDockerConfigSecret("eyJhdXRocyI6eyJodHRwczovL2luZGV4LmRvY2tlci5pby92MS8iOnsiYXV0aCI6ImRYTmxjanB3WVhOeiJ9fX0="))
}

func TestInvalidDockerConfigSecret(t *testing.T) {
	t.Parallel()

	assert.False(t, validDockerConfigSecret("eyJub3QiOiJkb2NrZXIgY29uZmlnIn0="))
	assert.False(t, validDockerConfigSecret("ew=="))
}

// TestDockerConfigSecretScalesLinearly guards against the validator
// turning quadratic on a config it has to reject: one long registry
// name over many `auth` values of the wrong type. encoding/json
// carries on after each of them and builds the path to it, registry
// name included, so a config decoded in one go costs the two
// multiplied together.
func TestDockerConfigSecretScalesLinearly(t *testing.T) {
	t.Parallel()

	// Half the config goes to the registry name, half to the values.
	token := func(size int) string {
		auths := strings.TrimSuffix(strings.Repeat(`"auth":1,`, size/18), ",")
		config := `{"auths":{"` + strings.Repeat("a", size/2) + `":{` + auths + `}}}`
		return base64.StdEncoding.EncodeToString([]byte(config))
	}
	measure := func(token string, iters int) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range 3 {
			start := time.Now()
			for range iters {
				assert.False(t, validDockerConfigSecret(token))
			}
			best = min(best, time.Since(start)/time.Duration(iters))
		}
		return best
	}

	// 16× apart. The small config is timed over as many runs as it
	// takes to do the work of the large one.
	dSmall := measure(token(4<<10), 16)
	dLarge := measure(token(64<<10), 1)

	// Linear is 16× and quadratic 256×: the ceiling leaves room on
	// both sides for a loaded host.
	const growthCeiling = 64
	if dSmall == 0 {
		t.Skip("clock too coarse to measure small config")
	}
	ratio := float64(dLarge) / float64(dSmall)
	assert.Lessf(t, ratio, float64(growthCeiling),
		"validDockerConfigSecret must not be quadratic: 16× config took %.1f× the time (small=%v, large=%v)",
		ratio, dSmall, dLarge)
}

// referenceDockerConfigSecret decodes the config in one go, as the
// definition [validDockerConfigSecret] has to agree with.
func referenceDockerConfigSecret(token string) bool {
	decoded, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return false
	}
	var cfg struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(decoded, &cfg); err != nil || len(cfg.Auths) == 0 {
		return false
	}
	for registry, auth := range cfg.Auths {
		if registry == "" || auth.Auth == "" {
			return false
		}
		if _, err := base64.StdEncoding.DecodeString(auth.Auth); err != nil {
			return false
		}
	}
	return true
}

func FuzzDockerConfigSecret(f *testing.F) {
	for _, config := range []string{
		"", `null`, `[]`, `{}`, `{"auths":null}`, `{"auths":[]}`, `{"auths":{}}`,
		`{"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNz"}}}`,
		`{"AUTHS":{"r":{"Auth":"eA=="}}}`,
		`{"auths":{"r":{"auth":"eA=="}}} trailing`,
		`{"auths":{"":{"auth":"eA=="}}}`,
		`{"auths":{"r":{}}}`, `{"auths":{"r":null}}`, `{"auths":{"r":1}}`,
		`{"auths":{"r":{"auth":""}}}`, `{"auths":{"r":{"auth":"?"}}}`,
		`{"auths":{"r":{"auth":1}}}`, `{"auths":{"r":{"auth":null}}}`,
		`{"auths":{"r":{"auth":1,"auth":"eA=="}}}`,
		`{"auths":{"r":{"auth":"eA==","auth":1}}}`,
		`{"auths":{"r":{"auth":"eA==","auth":null}}}`,
		`{"auths":{"r":{"auth":"eA==","x":{"auth":1}}}}`,
		`{"auths":{"r":{"auth":1},"r":{"auth":"eA=="}}}`,
		`{"auths":{"r":{"auth":"eA=="},"r":null}}`,
		`{"auths":{"r":{"auth":"eA=="},"r":{}}}`,
		`{"auths":{"r":{"auth":"eA=="}},"auths":{"s":{"auth":1}}}`,
		`{"auths":{"r":{"auth":"eA=="}},"auths":{"s":{"auth":"eQ=="}}}`,
	} {
		f.Add(config)
	}
	f.Fuzz(func(t *testing.T, config string) {
		token := base64.StdEncoding.EncodeToString([]byte(config))
		assert.Equal(t, referenceDockerConfigSecret(token), validDockerConfigSecret(token), "config %q", config)
	})
}

// TestDockerConfigSecretMatchesReference feeds [validDockerConfigSecret]
// configs whose members are repeated, null, of the wrong type or
// spelled in another case: the ones where decoding an entry on its
// own could part ways with decoding the config in one go.
func TestDockerConfigSecretMatchesReference(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewSource(1))
	pick := func(options ...string) string { return options[rng.Intn(len(options))] }
	object := func(member func() string) string {
		members := make([]string, rng.Intn(4))
		for i := range members {
			members[i] = member()
		}
		return "{" + strings.Join(members, ",") + "}"
	}
	value := func() string {
		return pick(`"dXNlcjpwYXNz"`, `"eA=="`, `"eA=="`, `"?"`, `""`, `1`, `null`, `true`, `[]`, `{}`, `{"auth":"eA=="}`)
	}
	entry := func() string {
		if rng.Intn(6) == 0 {
			return value()
		}
		return object(func() string { return `"` + pick("auth", "auth", "auth", "Auth", "AUTH", "x") + `":` + value() })
	}
	auths := func() string {
		if rng.Intn(8) == 0 {
			return value()
		}
		return object(func() string { return `"` + pick("r", "r", "s", "") + `":` + entry() })
	}

	const configs = 20_000
	valid := 0
	for range configs {
		config := object(func() string { return `"` + pick("auths", "auths", "auths", "AUTHS", "x") + `":` + auths() })
		token := base64.StdEncoding.EncodeToString([]byte(config))
		want := referenceDockerConfigSecret(token)
		if got := validDockerConfigSecret(token); got != want {
			t.Fatalf("config %s: want %t, got %t", config, want, got)
		}
		if want {
			valid++
		}
	}
	// Both outcomes have to be well represented for the comparison
	// to mean anything.
	assert.Greater(t, valid, configs/200)
	assert.Less(t, valid, configs/2)
}

func TestValidCloudflareAPIKey(t *testing.T) {
	t.Parallel()

	assert.True(t, validCloudflareAPIKey(strings.Repeat("a", 40)))
	assert.True(t, validCloudflareAPIKey(strings.Repeat("A", 40)))
}

func TestInvalidCloudflareAPIKey(t *testing.T) {
	t.Parallel()

	assert.False(t, validCloudflareAPIKey("cloudflare-digital-experience-monitoring"))
	assert.False(t, validCloudflareAPIKey("cloudflare_digital_experience_monitoring"))
}

func TestValidAWSBedrockLongLivedKey(t *testing.T) {
	t.Parallel()

	assert.True(t, validAWSBedrockLongLivedKey(bedrockKey()))
}

func TestInvalidAWSBedrockLongLivedKey(t *testing.T) {
	t.Parallel()

	assert.False(t, validAWSBedrockLongLivedKey("ABSKMCAk4WokBQ6h5EXDyutr1m9t94xbtTJMWt5nOd3Y3Tz073NzSuLWZM+9r88xzL5mXR76ZKv/o4KfM5wkB1qb9Habfw4+Zhs3a2GvuvLe3qdOghel0R7dUev0mt5pNm7eaVu1ut9cOePRJsy4hAHGtbEc+kR2nVAw+odag5/vmlXeW2ONfliLgMgExNu+r+SGBpiiKoig+AncpLRJwtJg990KlOXAh8YaNrG/YY5wVBeGFSk4MUINwYkDlNAfuoqCUIVSwav0OR7Bl"))
	assert.False(t, validAWSBedrockLongLivedKey("ABSK"+strings.Repeat("A", 128)))
}

func TestValidLuhn(t *testing.T) {
	t.Parallel()

	for _, value := range []string{
		"4111 1111 1111 1111",
		"5555-5555-5555-4444",
		"3782 822463 10005",
	} {
		assert.Truef(t, validLuhn(value), "%q should pass Luhn", value)
	}
}

func TestInvalidLuhn(t *testing.T) {
	t.Parallel()

	for _, value := range []string{
		"4111 1111 1111 1112",
		"1234567890123456",
		"424242",
	} {
		assert.Falsef(t, validLuhn(value), "%q should fail Luhn", value)
	}
}

func TestValidIBAN(t *testing.T) {
	t.Parallel()

	for _, value := range []string{
		"GB82 WEST 1234 5698 7654 32",
		"DE89 3704 0044 0532 0130 00",
		"FR14 2004 1010 0505 0001 3M02 606",
		"NL91 ABNA 0417 1643 00",
		"ES91 2100 0418 4502 0005 1332",
		"IT60 X054 2811 1010 0000 0123 456",
		"CH93 0076 2011 6238 5295 7",
		"BE68 5390 0754 7034",
	} {
		assert.Truef(t, validIBAN(value), "%q should be a valid IBAN", value)
	}
}

func TestInvalidIBAN(t *testing.T) {
	t.Parallel()

	for _, value := range []string{
		"GB82 TEST 1234 5698 7654 32",
		"DE89 3704 0044 0532 0130 01",
		"not an iban",
		"",
		"G",
		// Passes mod-97 but FC is not a registered IBAN country (the tail
		// of a UUID in a runner temp path plus the next line's timestamp).
		"fc48e0b3fd9f 2026",
		"FC48 E0B3 FD9F 2026",
		// Valid GB checksum shape but the wrong length for GB.
		"GB82 WEST 1234 5698 7654 3",
	} {
		assert.Falsef(t, validIBAN(value), "%q should not be a valid IBAN", value)
	}
}

func TestValidUSSSN(t *testing.T) {
	t.Parallel()

	assert.True(t, validUSSSN("123-45-6789"))
	assert.True(t, validUSSSN("123 45 6789"))
	assert.True(t, validUSSSN("123456789"))
}

func TestInvalidUSSSN(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"000-45-6789", "666-45-6789", "900-45-6789", "123-00-6789", "123-45-0000"} {
		assert.Falsef(t, validUSSSN(value), "%q should be rejected", value)
	}
}

func TestValidAWSAccessKeyID(t *testing.T) {
	t.Parallel()

	assert.True(t, validAWSAccessKeyID("AKIARZPUZDIKQEXAMPLE"))
	assert.True(t, validAWSAccessKeyID("ASIARZPUZDIKREXAMPLE"))
}

func TestInvalidAWSAccessKeyID(t *testing.T) {
	t.Parallel()

	assert.False(t, validAWSAccessKeyID("AKIAIOSFODNN7EXAMPLE"))
	assert.False(t, validAWSAccessKeyID("AKIAABCDEFGHIJKLMNOP"))
	assert.False(t, validAWSAccessKeyID("AKIA7ZPUZDIKREXAMPLE"))
}

func TestBase32Index(t *testing.T) {
	t.Parallel()

	assert.Equal(t, int64(0), base32Index("AAAAAAAA"))
	assert.Equal(t, int64(1), base32Index("AAAAAAAB"))
	assert.Equal(t, int64(-1), base32Index("AAAAAAA0"))
}

func TestBase62CRC32(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "000000", base62CRC32(""))
	assert.Equal(t, "1yBYBE", base62CRC32("ghp_"+strings.Repeat("A", 30)))
}
