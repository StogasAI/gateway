package redaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"

	"golang.org/x/crypto/sha3"
)

// Cryptocurrency addresses carry a checksum, so they match with no label: an address with a version
// byte and a double SHA-256 checksum in base58, as Bitcoin, Litecoin, Dogecoin, Tron and other chains
// write them; a Bitcoin or Litecoin segwit address in bech32 or bech32m; an Ethereum address, which every
// EVM chain uses, with the checksum of its capitals when it has both cases; and a Monero address.
const (
	base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	bech32Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	// longestCryptoAddress is the length of an integrated Monero address, the longest that matches.
	longestCryptoAddress = 106
)

var base58Values = func() (values [256]int8) {
	for index := range values {
		values[index] = -1
	}
	for index := range len(base58Alphabet) {
		values[base58Alphabet[index]] = int8(index)
	}
	return values
}()

var bech32Values = func() (values [256]int8) {
	for index := range values {
		values[index] = -1
	}
	for index := range len(bech32Alphabet) {
		character := bech32Alphabet[index]
		values[character] = int8(index)
		if character >= 'a' {
			values[character-'a'+'A'] = int8(index)
		}
	}
	return values
}()

// detectCryptoAddressAt finds the address that is the word from start to end.
func detectCryptoAddressAt(text []byte, start, end int, found *matchList) {
	if found.growing && end == len(text) && end-start <= longestCryptoAddress {
		// The address can go on.
		found.mayStart(start)
	}
	if cryptoAddress(text[start:end]) {
		found.add(start, end, EntityCryptoAddress, 80)
	}
}

// cryptoAddress reports whether value is a whole address. The shortest, a segwit address such as
// BC1SW50QGDZ25J, has 14 characters.
func cryptoAddress(value []byte) bool {
	switch length := len(value); {
	case length < 14:
		return false
	case length == 42 && value[0] == '0' && lowerASCII(value[1]) == 'x':
		return ethereumAddress(value[2:])
	case length == 95 || length == 106:
		return moneroAddress(value)
	case hasPrefixFoldASCII(value, "bc1") || hasPrefixFoldASCII(value, "ltc1"):
		return segwitAddress(value)
	case length >= 26 && length <= 35:
		return base58CheckAddress(value)
	}
	return false
}

// ethereumAddress reports whether hexadecimal is the 40 digits of an address: in one case, or with the
// capitals of EIP-55. The zero address belongs to nobody.
func ethereumAddress(hexadecimal []byte) bool {
	lower, upper := false, false
	for _, character := range hexadecimal {
		switch {
		case isASCIIDigit(character):
		case character >= 'a' && character <= 'f':
			lower = true
		case character >= 'A' && character <= 'F':
			upper = true
		default:
			return false
		}
	}
	if bytes.Count(hexadecimal, []byte("0")) == len(hexadecimal) {
		return false
	}
	if !lower || !upper {
		return true
	}
	folded := bytes.ToLower(hexadecimal)
	hash := sha3.NewLegacyKeccak256()
	hash.Write(folded)
	sum := hash.Sum(nil)
	for index, character := range hexadecimal {
		if isASCIIDigit(character) {
			continue
		}
		nibble := sum[index/2] >> 4
		if index%2 == 1 {
			nibble = sum[index/2] & 0x0f
		}
		if (nibble >= 8) != (character <= 'F') {
			return false
		}
	}
	return true
}

// base58CheckAddress reports whether value is 25 bytes in base58: a version byte, a hash of 20 bytes,
// and the first 4 bytes of the double SHA-256 of the rest. Each leading 1 stands for a zero byte.
func base58CheckAddress(value []byte) bool {
	// The number in pieces of 32 bits, the most significant first: 7 hold the 200 bits of 25 bytes.
	var pieces [7]uint32
	for _, character := range value {
		digit := base58Values[character]
		if digit < 0 {
			return false
		}
		carry := uint64(digit)
		for index := len(pieces) - 1; index >= 0; index-- {
			carry += uint64(pieces[index]) * 58
			pieces[index] = uint32(carry)
			carry >>= 32
		}
		if carry != 0 {
			return false
		}
	}
	if pieces[0] > 0xff {
		// More than 25 bytes.
		return false
	}
	var decoded [25]byte
	decoded[0] = byte(pieces[0])
	for index, piece := range pieces[1:] {
		binary.BigEndian.PutUint32(decoded[1+4*index:], piece)
	}
	ones, zeros := 0, 0
	for ones < len(value) && value[ones] == '1' {
		ones++
	}
	for zeros < len(decoded) && decoded[zeros] == 0 {
		zeros++
	}
	if ones != zeros {
		return false
	}
	first := sha256.Sum256(decoded[:21])
	second := sha256.Sum256(first[:])
	return bytes.Equal(second[:4], decoded[21:])
}

// moneroAddress reports whether value is a Monero address of the main network: standard, integrated or
// a subaddress. Monero writes each 8 bytes as 11 base58 characters and the last 5 bytes as 7, and the
// last 4 bytes are the start of the Keccak-256 of the rest.
func moneroAddress(value []byte) bool {
	if value[0] != '4' && value[0] != '8' {
		return false
	}
	var buffer [77]byte
	decoded := buffer[:0]
	for block := value; len(block) > 0; {
		size, bytesOut := 11, 8
		if len(block) < 11 {
			if len(block) != 7 {
				return false
			}
			size, bytesOut = 7, 5
		}
		number := uint64(0)
		for _, character := range block[:size] {
			digit := base58Values[character]
			high, low := bits.Mul64(number, 58)
			low, carry := bits.Add64(low, uint64(digit), 0)
			if digit < 0 || high != 0 || carry != 0 {
				return false
			}
			number = low
		}
		if bytesOut < 8 && number>>(8*bytesOut) != 0 {
			return false
		}
		for shift := 8 * (bytesOut - 1); shift >= 0; shift -= 8 {
			decoded = append(decoded, byte(number>>shift))
		}
		block = block[size:]
	}
	// The network byte of a standard address, an integrated one and a subaddress.
	switch {
	case len(decoded) == 69 && (decoded[0] == 18 || decoded[0] == 42), len(decoded) == 77 && decoded[0] == 19:
	default:
		return false
	}
	hash := sha3.NewLegacyKeccak256()
	hash.Write(decoded[:len(decoded)-4])
	return bytes.Equal(hash.Sum(nil)[:4], decoded[len(decoded)-4:])
}

// segwitAddress reports whether value is a Bitcoin or Litecoin segwit address: bech32 for version 0
// (BIP 173), bech32m for later versions (BIP 350), in one case.
func segwitAddress(value []byte) bool {
	if len(value) > 90 || !bytes.Equal(value, bytes.ToLower(value)) && !bytes.Equal(value, bytes.ToUpper(value)) {
		return false
	}
	separator := bytes.LastIndexByte(value, '1')
	human := bytes.ToLower(value[:separator])
	if string(human) != "bc" && string(human) != "ltc" || len(value)-separator-1 < 7 {
		return false
	}
	data := make([]byte, 0, len(value)-separator-1)
	for _, character := range value[separator+1:] {
		digit := bech32Values[character]
		if digit < 0 {
			return false
		}
		data = append(data, byte(digit))
	}
	checksum := bech32Polymod(human, data)
	version := data[0]
	switch {
	case version == 0 && checksum != 1, version > 0 && version <= 16 && checksum != 0x2bc830a3, version > 16:
		return false
	}
	program, ok := regroupBits(data[1:len(data)-6], 5, 8)
	if !ok || len(program) < 2 || len(program) > 40 {
		return false
	}
	return version != 0 || len(program) == 20 || len(program) == 32
}

func bech32Polymod(human, data []byte) uint32 {
	generators := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	checksum := uint32(1)
	step := func(value byte) {
		top := checksum >> 25
		checksum = (checksum&0x1ffffff)<<5 ^ uint32(value)
		for index, generator := range generators {
			if top>>index&1 == 1 {
				checksum ^= generator
			}
		}
	}
	for _, character := range human {
		step(character >> 5)
	}
	step(0)
	for _, character := range human {
		step(character & 31)
	}
	for _, value := range data {
		step(value)
	}
	return checksum
}

// regroupBits regroups values of from bits into values of to bits, without padding: what is left over
// is fewer than from bits, all zero.
func regroupBits(values []byte, from, to uint) ([]byte, bool) {
	var out []byte
	accumulator, bits := uint32(0), uint(0)
	for _, value := range values {
		accumulator = accumulator<<from | uint32(value)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(accumulator>>bits))
		}
		accumulator &= 1<<bits - 1
	}
	return out, bits < from && accumulator == 0
}
