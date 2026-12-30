// Package prooftest checks receipts for the gateway's tests apart from the Rust signer: RFC 8785
// through another implementation, then each side's salted commitment and the signed message.
package prooftest

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/StogasAI/stogas/go/reference"
	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof"
)

// VerifyReceipt reports whether the receipt in object binds the request and the response, each
// one JSON object as it was sent, to the node whose boot document hashes to boot.
func VerifyReceipt(public reference.PublicKey, object proof.Object, boot [64]byte, request, response []byte) bool {
	return VerifyDigests(public, object, boot, Digest(request, "encryption_keys"), Digest(response, "stogas"))
}

// Digest is the SHA-512 of a JSON object's RFC 8785 form without its excluded top-level
// members, or nil when the content is not one JSON object.
func Digest(content []byte, excluded ...string) []byte {
	var fields map[string]json.RawMessage
	if json.Unmarshal(content, &fields) != nil || fields == nil {
		return nil
	}
	for _, name := range excluded {
		delete(fields, name)
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return nil
	}
	canonical, err := jsoncanonicalizer.Transform(encoded)
	if err != nil {
		return nil
	}
	digest := sha512.Sum512(canonical)
	return digest[:]
}

// ResponsesDigest digests a Responses stream as it was sent: the response in its last event, and
// then the list of the data of all its events, where the last has no stogas member. It is nil when
// the stream is not one of a Responses request.
func ResponsesDigest(stream string) []byte {
	var events [][]byte
	var response []byte
	for block := range strings.SplitSeq(stream, "\n\n") {
		_, data, found := strings.Cut(block, "data: ")
		if !found {
			continue
		}
		var event struct {
			Response json.RawMessage `json:"response"`
			Stogas   json.RawMessage `json:"stogas"`
		}
		if json.Unmarshal([]byte(data), &event) != nil {
			return nil
		}
		canonical, err := jsoncanonicalizer.Transform([]byte(data))
		if event.Stogas != nil {
			response = Digest(event.Response)
			var fields map[string]json.RawMessage
			if json.Unmarshal(canonical, &fields) != nil {
				return nil
			}
			delete(fields, "stogas")
			encoded, _ := json.Marshal(fields)
			canonical, err = jsoncanonicalizer.Transform(encoded)
		}
		if err != nil {
			return nil
		}
		events = append(events, canonical)
	}
	if response == nil {
		return nil
	}
	list := sha512.Sum512(slices.Concat([]byte("["), bytes.Join(events, []byte(",")), []byte("]")))
	return append(response, list[:]...)
}

// VerifyDigests is VerifyReceipt for content that is already digested, such as a stream's
// assembled response. A response's digest of 128 bytes is that of a Responses stream, which the
// receipt commits as the response and as the list of its events.
func VerifyDigests(public reference.PublicKey, object proof.Object, boot [64]byte, request, response []byte) bool {
	receipt := object.Receipt
	if object.Salts == nil || receipt.Schema != "stogas.receipt.v1" || receipt.BootSHA512 != hex.EncodeToString(boot[:]) ||
		len(request) != sha512.Size || len(response) != sha512.Size && len(response) != 2*sha512.Size {
		return false
	}
	signed := []byte("stogas.receipt.v1\x00")
	committed := []string{receipt.RequestCommitment, receipt.ResponseCommitment}
	sides, salts, digests := []string{"request", "response"}, []string{object.Salts.Request, object.Salts.Response}, [][]byte{request, response[:sha512.Size]}
	if len(response) > sha512.Size {
		committed, sides = append(committed, receipt.EventsCommitment), append(sides, "events")
		salts, digests = append(salts, object.Salts.Response), append(digests, response[sha512.Size:])
	} else if receipt.EventsCommitment != "" {
		return false
	}
	for index, side := range sides {
		commitment := commitment(side, salts[index], digests[index])
		if commitment == nil || committed[index] != hex.EncodeToString(commitment) {
			return false
		}
		signed = append(signed, commitment...)
	}
	encoded, err := json.Marshal(object)
	var bag map[string]json.RawMessage
	if err != nil || json.Unmarshal(encoded, &bag) != nil {
		return false
	}
	delete(bag, "receipt")
	delete(bag, "salts")
	if encoded, err = json.Marshal(bag); err != nil {
		return false
	}
	canonical, err := jsoncanonicalizer.Transform(encoded)
	var signature reference.Signature
	if err != nil || json.Unmarshal(receipt.Signature, &signature) != nil {
		return false
	}
	digest := sha512.Sum512(canonical)
	return public.VerifyLasting(append(signed, digest[:]...), signature) == nil
}

func commitment(side, salt string, digest []byte) []byte {
	value, err := hex.DecodeString(salt)
	if err != nil || len(value) != 32 || salt != hex.EncodeToString(value) {
		return nil
	}
	sum := sha512.Sum512(bytes.Join([][]byte{[]byte("stogas.receipt.v1.commitment\x00" + side + "\x00"), value, digest}, nil))
	return sum[:]
}
