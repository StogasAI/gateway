package redaction

import "testing"

// The addresses come from BIP 350, EIP-55 and the Monero project, and the base58 ones from the chains
// they belong to: the Bitcoin genesis block, BIP 16, and well-known Litecoin, Dogecoin and Tron addresses.
func TestCryptocurrencyAddressesMatchByTheirChecksum(t *testing.T) {
	t.Parallel()
	valid := []string{
		"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "LaMT348PWRnrqeeWArpwQPbuanpXDZGEUz",
		"DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
		"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
		"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", "BC1SW50QGDZ25J",
		"bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
		"0x52908400098527886E0F7030069857D2E4169EE7", "0xde709f2102306220921060314715629080e2fb77",
		"44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
		"888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H",
		"4LL9oSLmtpccfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2bYXZKKQePHES9khPK",
	}
	invalid := []string{
		// A changed character, a zero byte too many, and the invalid segwit addresses of BIP 350 on the main
		// network.
		"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", "11A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
		"BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
		"bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
		"BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", "bc1pw5dgrnzv",
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
		"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf", "bc1gmk9yu",
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kV8f3t4",
		// A test network, a wrong capital of EIP-55, the zero address, and a Monero address with a changed character.
		"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD",
		"0x0000000000000000000000000000000000000000", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe",
		"44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3B",
	}
	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternBankIdentifiers}})
	redacts := func(text, want string) {
		t.Helper()
		if out, _, err := NewWithPolicy(policy).redactBytes([]byte(text)); err != nil || string(out) != want {
			t.Errorf("%s => %q, %v; want %q", text, out, err, want)
		}
	}
	for _, address := range valid {
		redacts("Send to "+address+" now", "Send to <CRYPTO_ADDRESS> now")
	}
	// An address is a whole word.
	for _, text := range append(invalid, "x1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNax", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed0") {
		redacts("Send to "+text+" now", "Send to "+text+" now")
	}
}
