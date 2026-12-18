package redaction

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// joins matches where one word ends and the next one starts, as in dbPassword and DBPassword.
var joins = regexp.MustCompile("^([a-z0-9][A-Z]|[A-Z][A-Z][a-z])")

// referenceCredentialLabel reads a word part by part, where the production code compares it from its end.
func referenceCredentialLabel(word string) credentialKind {
	letters := func(text string) string {
		return strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(text, "_", ""), "-", ""))
	}
	if kind := credentialLabels[letters(word)]; kind != credentialNone {
		return kind
	}
	for start := range len(word) {
		if word[start] == '_' || word[start] == '-' ||
			start > 0 && word[start-1] != '_' && word[start-1] != '-' && !joins.MatchString(word[start-1:min(len(word), start+2)]) {
			continue
		}
		for _, suffix := range credentialSuffixes {
			if letters(word[start:]) == suffix.text && !(suffix.kind == credentialToken && pageToken([]byte(word[:start]))) {
				return suffix.kind
			}
		}
	}
	// A setting in capitals, as in APP_KEY, whose name starts as a shell requires.
	if word != "" && word == strings.ToUpper(word) && (word[0] == '_' || word[0] >= 'A' && word[0] <= 'Z') {
		for start := len(word) - 1; start > 1; start-- {
			if word[start-1] != '_' || word[start] == '_' || word[start] == '-' || letters(word[start:]) != "key" {
				continue
			}
			for _, part := range strings.Split(word[:start-1], "_") {
				if slices.Contains(openKeys, strings.ToLower(part)) {
					return credentialNone
				}
			}
			return credentialKey
		}
	}
	return credentialNone
}

func TestCredentialLabels(t *testing.T) {
	for label, want := range credentialLabels {
		for mask := range 1 << len(label) {
			value := []byte(label)
			for i := range value {
				if mask&(1<<i) != 0 {
					value[i] -= 'a' - 'A'
				}
			}
			if got := credentialLabel(value); got != want {
				t.Fatalf("%q: got %d, want %d", value, got, want)
			}
		}
		for _, separator := range []string{"_", "-", "_-_"} {
			value := strings.Join(strings.Split(label, ""), separator)
			for _, prefix := range []string{"", "service_", "project-", "service", "Service1", "next_page_"} {
				input := prefix + value
				if got, want := credentialLabel([]byte(input)), referenceCredentialLabel(input); got != want {
					t.Fatalf("%q: got %d, want %d", input, got, want)
				}
			}
		}
	}
	for word, want := range map[string]credentialKind{
		"DB_PASSWORD": credentialPassword, "dbPassword": credentialPassword, "DBPassword": credentialPassword, "MYSQL_PWD": credentialPassword, "SMTP_PASS": credentialPassword, "PGPASSWORD": credentialPassword,
		"bypass": credentialNone, "compass": credentialNone, "passwordHint": credentialNone, "password_reset_url": credentialNone,
		"x-auth-token": credentialToken, "csrfToken": credentialToken, "nextPageToken": credentialNone, "NextContinuationToken": credentialNone, "max_tokens": credentialNone,
		"AWS_SECRET_ACCESS_KEY": credentialSecret, "AccountKey": credentialSecret, "publicKey": credentialNone, "cache_key": credentialNone, "api_key_id": credentialNone,
	} {
		if got := credentialLabel([]byte(word)); got != want {
			t.Errorf("%q: got %d, want %d", word, got, want)
		}
	}
}

func FuzzCredentialLabel(f *testing.F) {
	for _, seed := range []string{"serviceSecret", "prefix_API_KEY", "awssessiontoken", "Bearer", "ordinary", strings.Repeat("_", 100) + "secret", strings.Repeat("x", 100) + "Password", "nextPageToken"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, word string) {
		if len(word) > 4096 {
			return
		}
		// The scanner passes words of ASCII identifiers only.
		for _, character := range []byte(word) {
			if !isIdentifierByte(character) && character != '-' {
				return
			}
		}
		if got, want := credentialLabel([]byte(word)), referenceCredentialLabel(word); got != want {
			t.Fatalf("%q: got %d, want %d", word, got, want)
		}
	})
}

// Source code, schemas and documents use the names of credentials all the time. These lines are from
// published packages and their documentation.
func TestNamesOfCredentialsAreNoCredentials(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternAPIKeysAndSecrets}})
	for _, source := range []string{
		// Types.
		"interface Login { username: string; password: string; token: Uint8Array }",
		"function connect(user: string, password: BinaryLike, options: CipherCCMOptions)",
		"password: Promise<string>;", "credentials: Provider<AwsCredentialIdentity>;", "secretKey: TArg<Uint8Array>): void", "password: Optional[str] = None",
		"password varchar(255) NOT NULL", "password TEXT NOT NULL", "Password string `json:\"password\"`", "private_key: crypto.KeyLike", "password: SecretStr",
		`{"type":"object","properties":{"password":{"type":"string"}},"required":["password"]}`, `"password": "string"`, "'password' => 'required|min:8|confirmed',",
		// Expressions.
		"const apiKey = process.env.MY_API_KEY_2;", "apiKey: process.env.UPSTASH_REDIS_REST_TOKEN!,", "token = request.headers.get('Authorization')",
		"password = os.environ[\"DB_PASSWORD\"]", "password = getpass.getpass()", "secret_key=os.getenv('SECRET_KEY')", "password := strings.TrimSpace(input)",
		"const token = this.bytePairStringRankEncoder.get(piece)", "const secretKey = Fn.toBytes(Fn.create(seedScalar));", "const token = match[1]",
		"privateKey = decodeBase64UrlSafe(input)", "if (data.password === data.confirm) {", "this.password = user.password;", "password: hashedPassword,", "token=token,",
		"profile.oauth.refresh_token = token.refresh_token;", "password = new_password", "export const ENV_SECRET = \"AWS_SECRET_ACCESS_KEY\";", "PASSWORD: ${{ secrets.DB_PASSWORD }}",
		"password: !Ref DatabasePassword", "const sharedSecret = secp256k1.getSharedSecret(privateKey, publicKey)", "token: SyntaxKind.EndOfFileToken): EndOfFileToken",
		"type ArrowToken = PunctuationToken<SyntaxKind.EqualsGreaterThanToken>;", "secret_access_key: SandboxesProxyAwsStaticConfig.SecretAccessKey;",
		"type ___PluginObject<S extends PluginPass = PluginPass> = PluginObject<S>;", "type Scheme = SecuritySchemeOauth2Password | SecuritySchemeOauth2Application;",
		"argon2d: (password: KDFInput, salt: KDFInput) => void", "type Kind = 'password' | 'totp2025';", "type Kind =\n  | OAuthPassword\n  | OAuth2Client;",
		"const psalt = (passphrase: string) => nfkd('mnemonic' + passphrase)", "hash(salt: Uint8Array, password: Uint8Array): Promise<Uint8Array>",
		"import {\n  ServiceToken,\n  ServiceTokenUpdateParams,\n  ServiceTokensV4PagePaginationArray,\n} from './service-tokens';",
		"  \"LANGCHAIN_API_KEY\",\n  \"LANGCHAIN_TRACING_V2\",\n  \"LANGCHAIN_PROJECT_2\",", "proxy_pass http://localhost:3000/_next/webpack-hmr;",
		"const SAFE_ACCESS_TOKEN = /^[A-Za-z0-9._~+/-]+=*$/u;", "const x25519PrivateKey = Ed25519.toX25519PrivateKey({ privateKey })", "privateKey: privateKey_secp256k1,", "readonly STENCIL_PASS_DEPTH_PASS: 0x0B96;",
		"$password = ConvertTo-SecureString $plain", "SELECT id FROM users WHERE password = @password AND name = :name", "password: *default_password", "password = \"#{password}\"",
		"print(\"password: %(password)s\" % user)", "const getToken: () => Promise<Token> = () => fetchToken2;", "input(\"Password: \").strip()", "fmt.Fprintf(os.Stderr, \"Enter %s keys passphrase: \", role)", "prompt(\"Repeat passphrase: Enter passphrase: \", eb.String())",
		"PARTITION_KEY=user#2024-01-15T10:00:00Z", "NEXT_PUBLIC_POSTHOG_KEY=phc_Ab3d9Fg2Hj5Kl8Mn1Pq4Rs7Tv0Wx3Yz6Ab9Cd2Ef5Gh", "RECAPTCHA_SITE_KEY=6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI",
		"SORT_KEY=created_at_2024_01_01", "\tcredPass, credUserOk := creds[user]\n\tif !credUserOk || compare([]byte(pass), []byte(credPass)) != 1 {\n\t\tbasicAuthFailed(w, realm)",
		"\tpassword, _ := u.User.Password()\n\treturn \"Basic \" + basicAuth(username, password)\n\t}\n\treturn \"\"", "IDEMPOTENCY_KEY=order-2024-01-15-00017-retry", "CACHE_KEY=v2-deps-linux-x64-node20", "SSH_KEY=~/.ssh/id_ed25519", "GPG_KEY=0x3AA5C34371567BD2",
		"https://example.com/a?design=1&signature=block-letters-2024", "curl -u $USER:$PASS https://x", "curl -u username:password https://x", "curl -u \"${USER}:${TOKEN}\" https://x",
		"curl -u ana https://x", "curl -u user:pass https://x", "curl --upload-file a:b https://x", "curl https://x/-u/a:b", "read -s -p 'Enter your password: ' password_1",
		"Pass `autoSubmit` to submit the form.", "To pass `--bundler wrangler2`, add the option.", "identified by `code: 'ERR_INVALID_CHAR2'`",
		`"name": "password", "type": "string2"`, "<input type=\"password\" name=\"password\" required>", "<password>string</password>", "<th>Password</th>\n<th>Last login</th>",
		"EncryptedPassword: meta.Item2,", "BearerToken *BearerToken `protobuf:\"bytes,6,opt,name=bearer_token,json=bearerToken,proto3,oneof\"`", "serviceStartName *uint16, password *uint16) (handle Handle)",
		"parse(username, password, hostname, port)\nparse(protocol, username, password, hostname)", "\"password\": a2a.OAuth2SecurityScheme{Flows: flows}", "type Passwd = struct {",
		"case \"tlsCertificateKeyPassword\":\n\tcontinue\n", "credentials:\n  - password:\n  - headers:\n", "Here the function identified by \"repeat2\" is overwritten.",
		"docker run --volume \"$PWD:/src:ro\" image", "[ \"$PWD\" = '/test1/test2' ]", "signing_password:sigstore-secrets/pgp-private-key-password",
		"<link href=\"https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap\">", "http://localhost:4873/@scope/package", "https://user@contoso.com:443/a", "postgresql://%s:%s@%s/",
		// Placeholders.
		"password: \"*** REDACTED ***\"", "password: [REDACTED]", "\"password\": \"**redacted**\"",
		"API_KEY=<your-api-key>", "api_key = \"your-api-key-goes-here-123\"", "password=$DB_PASSWORD", "password: {{ vault_password_2 }}", "PASSWORD=changeme", "password: ********", "password: ••••••••",
		"apiKey: 'YOUR_OPENAI_API_KEY_2'",
		// Text about credentials.
		"The password policy requires twelve characters.", "Password Requirements: at least 8 characters", "Password: Please enter at least 8 characters", "Use a password manager.",
		"Never share your password online!", "Your password is required.", "The password is case-sensitive and expires in 90 days.", "Enter the one-time password (TOTP) from your device.",
		`"forgotPassword": "Forgot your password?"`, `"password": "Password"`, `{"password": "Passwort"}`, `{"password": "Contraseña"}`, `"changePassword": "Change it now"`,
		"| password | string | The password of the user |\n| username | string | The name |", "A single token insertion/deletion recovery", "the secret-key message-authentication code",
		"Your token is valid for 2 hours.", "Use the Bearer token-based-authentication-2 scheme", "Password changed: 2026-12-15", "The password hash uses argon2id with sha256.",
		// Values that are public or that a tool needs back.
		"PWD=/home/ana/projects/app", "PWD: '/Users/maciej'", "\"PWD\":\"/some/file/path\"", "private_key: /etc/ssl/private/server1.pem", "token: '0x2dc3685cA34163952CF4A5395b0039c00DFa851D'",
		`{"nextPageToken":"CAUQAA8kLmN0pQrStUvWxYz12345"}`, "DATABASE_URL=postgres://app@localhost:5432/mydb1", "const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token2';",
		"id_pkcs9_at_challengePassword = \"1.2.840.113549.1.9.7\"", "token: 550e8400-e29b-41d4-a716-446655440000",
	} {
		if out, changed, err := NewWithPolicy(policy).redactBytes([]byte(source)); err != nil || changed {
			t.Errorf("%q\n  became %q, %v", source, out, err)
		}
	}
}

// People and programs write a password after its name in many ways.
func TestLabeledCredentials(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternAPIKeysAndSecrets}})
	const random = "Zx81kQ9vLm2Rt7Yp"
	for _, test := range []struct{ source, want string }{
		// Settings, parameters and commands.
		{"DB_PASSWORD=hunter2", "DB_PASSWORD=<CREDENTIAL>"},
		{"POSTGRES_PASSWORD=huntertwo\nMYSQL_PWD=sunshine SMTP_PASS=letmein1", "POSTGRES_PASSWORD=<CREDENTIAL>\nMYSQL_PWD=<CREDENTIAL> SMTP_PASS=<CREDENTIAL>"},
		{"PGPASSWORD=hunter2 psql -h db", "PGPASSWORD=<CREDENTIAL> psql -h db"},
		{"Server=db;User Id=sa;Password=sunshine;Encrypt=true", "Server=db;User Id=sa;Password=<CREDENTIAL>;Encrypt=true"},
		{"https://api.example.com/login?user=ana&password=sunshine&next=1", "https://api.example.com/login?user=ana&password=<CREDENTIAL>&next=1"},
		{"mysqldump --password=sunshine --user root; tool --password sunshine", "mysqldump --password=<CREDENTIAL> --user root; tool --password <CREDENTIAL>"},
		{"DefaultEndpointsProtocol=https;AccountKey=" + random + "+/aB3dE6gH9==;EndpointSuffix=core.windows.net", "DefaultEndpointsProtocol=https;AccountKey=<CREDENTIAL>;EndpointSuffix=core.windows.net"},
		{"CREATE USER ana IDENTIFIED BY 'sunshine'; alter role ana with password 'sunshine'", "CREATE USER ana IDENTIFIED BY '<CREDENTIAL>'; alter role ana with password '<CREDENTIAL>'"},
		// Source code and JSON.
		{`const password = "correct-horse-battery-staple";`, `const password = "<CREDENTIAL>";`},
		{`password: 'ahotproject',`, `password: '<CREDENTIAL>',`},
		{`{"db":{"password":"hunter2","passwordHash":"$2b$10$N9qo8uLOickgx2ZMRZoMye"}}`, `{"db":{"password":"<CREDENTIAL>","passwordHash":"<CREDENTIAL>"}}`},
		{`{"password": 12345678, "pin": 1234}`, `{"password": <CREDENTIAL>, "pin": 1234}`},
		{"password => 'hunter2'", "password => '<CREDENTIAL>'"},
		{"auth: { user: 'ana', pass: 'abcd efgh ijkl mnop' }", "auth: { user: 'ana', pass: '<CREDENTIAL>' }"},
		{"apiKey: '" + random + "'", "apiKey: '<CREDENTIAL>'"},
		{"api_key: " + random, "api_key: <CREDENTIAL>"},
		{"token: MTk4NjIyNDgzNDcxOTI1MjQ4." + "Cl2FMQ.ZnCjm1XVW7vRze4b7Cq4se7kKWs", "token: <VENDOR_TOKEN>"},
		{"secretKey = 4f9d2c7b8a1e6053f9d2c7b8a1e60534", "secretKey = <CREDENTIAL>"},
		// Settings whose names say only that they are keys, the scheme of Okta, and what signs a web address.
		{"APP_KEY=base64:" + random + "= SENTRY_KEY=" + random, "APP_KEY=base64:<CREDENTIAL> SENTRY_KEY=<CREDENTIAL>"},
		{"ENCRYPTION_KEY=" + random + "\nsigningKey: '" + random + "'\nOcp-Apim-Subscription-Key: " + random, "ENCRYPTION_KEY=<CREDENTIAL>\nsigningKey: '<CREDENTIAL>'\nOcp-Apim-Subscription-Key: <CREDENTIAL>"},
		{"Authorization: SSWS 00QCjAl4MlV-WPXM9ABx3bVChNd5FwWqD7wVZxNtB1", "Authorization: SSWS <CREDENTIAL>"},
		{"https://acct.blob.core.windows.net/c/b?sv=2022-11-02&sr=b&sig=Ab3%2Bd9Fg2Hj5Kl8Mn1Pq4Rs7Tv0Wx3Yz6Ab9Cd2Ef5Gh%3D&se=2026-01-01", "https://acct.blob.core.windows.net/c/b?sv=2022-11-02&sr=b&sig=<CREDENTIAL>&se=2026-01-01"},
		// The user of a command.
		{"curl -u ana:hunter2 https://api.example.com", "curl -u ana:<CREDENTIAL> https://api.example.com"},
		{"curl -s \\\n  --user 'ana:correct horse' \\\n  https://api.example.com\ncurl -uana:hunter2 -U \"proxy:s3cret\" https://x", "curl -s \\\n  --user 'ana:<CREDENTIAL>' \\\n  https://api.example.com\ncurl -uana:<CREDENTIAL> -U \"proxy:<CREDENTIAL>\" https://x"},
		// Sentences and documents.
		{"Password: sunshine", "Password: <CREDENTIAL>"},
		{"My password is hunter2.", "My password is <CREDENTIAL>"},
		{"The password for the staging server is Xk29!fj, thanks", "The password for the staging server is <CREDENTIAL>, thanks"},
		{"Password for admin: hunter2", "Password for admin: <CREDENTIAL>"},
		{"Please change my password to S3cure!Pass today", "Please change my password to <CREDENTIAL> today"},
		{"**Password:** hunter2 and **Password**: `hunter3`", "**Password:** <CREDENTIAL> and **Password**: `<CREDENTIAL>`"},
		{"Password - hunter2", "Password - <CREDENTIAL>"},
		{"Your temporary password is:\n\n  Xk29fj!a\n\nSign in", "Your temporary password is:\n\n  <CREDENTIAL>\n\nSign in"},
		{"| Password | hunter2 |", "| Password | <CREDENTIAL> |"},
		{"wifi password “Sommer2024”", "wifi password “<CREDENTIAL>”"},
		// The members and elements of a document that hold the name and the value.
		{`[{"name":"DB_PASSWORD","value":"sunshine"},{"key": "api_key", "value": "` + random + `"}]`, `[{"name":"DB_PASSWORD","value":"<CREDENTIAL>"},{"key": "api_key", "value": "<CREDENTIAL>"}]`},
		{"env:\n  - name: DB_PASSWORD\n    value: sunshine\n  - name: DB_USER\n    value: administrator", "env:\n  - name: DB_PASSWORD\n    value: <CREDENTIAL>\n  - name: DB_USER\n    value: administrator"},
		{`<add key="DbPassword" value="sunshine" /><setting name="user" value="administrator" />`, `<add key="DbPassword" value="<CREDENTIAL>" /><setting name="user" value="administrator" />`},
		{"ParameterKey=DBPassword,ParameterValue=sunshine", "ParameterKey=DBPassword,ParameterValue=<CREDENTIAL>"},
		{"<username>ana</username><password>sunshine</password>", "<username>ana</username><password><CREDENTIAL></password>"},
		{`<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">HelloWorld</wsse:Password>`,
			`<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText"><CREDENTIAL></wsse:Password>`},
		{"<key>password</key>\n<string>sunshine</string>\n<name>db.password</name>\n<value>sunshine</value>", "<key>password</key>\n<string><CREDENTIAL></string>\n<name>db.password</name>\n<value><CREDENTIAL></value>"},
		// HTML.
		{"<b>Password:</b> hunter2<br>Bye", "<b>Password:</b> <CREDENTIAL><br>Bye"},
		{"<p>Your password is <strong>hunter2</strong></p>", "<p>Your password is <strong><CREDENTIAL></strong></p>"},
		{"<tr>\n  <td style=\"padding: 8px; border: 1px solid #ddd; font-family: sans-serif\">Password</td>\n  <td>hunter2</td>\n</tr>", "<tr>\n  <td style=\"padding: 8px; border: 1px solid #ddd; font-family: sans-serif\">Password</td>\n  <td><CREDENTIAL></td>\n</tr>"},
		{"Password:&nbsp;sunshine</p>", "Password:&nbsp;<CREDENTIAL></p>"},
		// Hashes of passwords.
		{"root:$6$rounds=5000$usesomesillystri$KqJWpanXZHKq2BOB43TSaYhEWsQ1Lr5QNyPCDH/Tp.6:19000:0:99999:7:::", "root:<CREDENTIAL>:19000:0:99999:7:::"},
		{"hash $2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW and $argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b7dWRWJTmaaJObG", "hash <CREDENTIAL> and <CREDENTIAL>"},
		{"password_digest: {SSHA}DkMTwBl+a/3DQTxCYEApdUtNXGgdUac3, userPassword: {SSHA}DkMTwBl+a/3DQTxCYEApdUtNXGgdUac3", "password_digest: {SSHA}DkMTwBl+a/3DQTxCYEApdUtNXGgdUac3, userPassword: <CREDENTIAL>"},
		// Other languages.
		{"Passwort: Sommer2024!", "Passwort: <CREDENTIAL>"},
		{"Das Passwort für den Server ist Sommer2024", "Das Passwort für den Server ist <CREDENTIAL>"},
		{"Mi contraseña es Verano2024 y mot de passe : Soleil99", "Mi contraseña es <CREDENTIAL> y mot de passe : <CREDENTIAL>"},
		{"Мой пароль: Привет123", "Мой пароль: <CREDENTIAL>"},
		{"密码：abc12345，谢谢", "密码：<CREDENTIAL>，谢谢"},
		{"密码是abc12345。", "密码是<CREDENTIAL>。"},
		{"パスワードはabc12345です", "パスワードは<CREDENTIAL>です"},
		{"비밀번호는 abc12345입니다", "비밀번호는 <CREDENTIAL>입니다"},
		// Headers.
		{"Authorization: " + random, "Authorization: <CREDENTIAL>"},
		{"curl -H 'cookie: theme=dark; session=" + random + "; lang=en' https://app", "curl -H 'cookie: theme=dark; session=<CREDENTIAL>; lang=en' https://app"},
		{"Set-Cookie: sid=" + random + "; Path=/; HttpOnly", "Set-Cookie: sid=<CREDENTIAL>; Path=/; HttpOnly"},
		// Tables of accounts.
		{"url,username,password,note\nhttps://a.io,ana,sunshine,x\nhttps://b.io,bo,!hunter2&x,y", "url,username,password,note\nhttps://a.io,ana,<CREDENTIAL>,x\nhttps://b.io,bo,<CREDENTIAL>,y"},
		{"| User | Passwort |\n|---|---|\n| ana | sunshine |\n| bo | hunter2 |", "| User | Passwort |\n|---|---|\n| ana | <CREDENTIAL> |\n| bo | <CREDENTIAL> |"},
		{"user;password\nana;\"sun \"\"shine\"\"\"\nbo;Привет123", "user;password\nana;\"<CREDENTIAL>\"\nbo;<CREDENTIAL>"},
		{" user | password\n------+----------\n ana  | sunshine\n bo   | `sunshine`", " user | password\n------+----------\n ana  | <CREDENTIAL>\n bo   | `<CREDENTIAL>`"},
		{"user,pass,fail\nana,hunter2,x\nunit,passed,x", "user,pass,fail\nana,<CREDENTIAL>,x\nunit,passed,x"},
		{"name,api_key\nprod," + random + "\ntest,none", "name,api_key\nprod,<CREDENTIAL>\ntest,none"},
	} {
		if out, _, err := NewWithPolicy(policy).redactBytes([]byte(test.source)); err != nil || string(out) != test.want {
			t.Errorf("%q\n  got %q, %v\n want %q", test.source, out, err, test.want)
		}
	}
}
