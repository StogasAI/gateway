package billing

// SnapshotOf gives tests that also read the gateway above this package a key with the credentials.
func SnapshotOf(credentials map[string][]CredentialSelection) *KeyConfigSnapshot {
	return &KeyConfigSnapshot{Credentials: credentials, index: indexCredentials(credentials)}
}
