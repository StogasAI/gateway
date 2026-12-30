package webhookclient

import (
	"encoding/json"
	"net/url"
)

// OmitToolCredentials takes the credentials out of the tools of a Responses request, which a
// receiver must not get. A remote MCP tool carries them so that the provider can reach its server:
// it replaces the authorization and header values of each tool, and keeps only the origin of its
// server URL, where servers also take tokens. It replaces the value of each domain secret of a
// container's network policy too. What the gateway does not know of a tool (schemas.WithAsWritten) can be
// a credential as well, so a receiver gets the type and the name of a tool of an unknown type, and any other
// tool without its unknown fields. Tools that it cannot read leave the request.
func OmitToolCredentials(request map[string]json.RawMessage) {
	raw, ok := request["tools"]
	if !ok {
		return
	}
	if tools, ok := omitCredentials(raw); ok {
		request["tools"] = tools
	} else {
		delete(request, "tools")
	}
}

// omitCredentials returns the tools without their credentials, and false when it cannot read them.
func omitCredentials(raw json.RawMessage) (json.RawMessage, bool) {
	var tools []map[string]json.RawMessage
	if json.Unmarshal(raw, &tools) != nil {
		return nil, false
	}
	omitted := json.RawMessage(`"[omitted]"`)
	changed := false
	for _, tool := range tools {
		if value, ok := tool["as_written"]; ok {
			var written struct {
				Type json.RawMessage `json:"type"`
			}
			if json.Unmarshal(value, &written) != nil {
				return nil, false
			}
			if string(tool["type"]) == `"as_written"` {
				tool["type"] = written.Type
			}
			delete(tool, "as_written")
			changed = true
		}
		if members, ok := tool["tools"]; ok {
			if tool["tools"], ok = omitCredentials(members); !ok {
				return nil, false
			}
			changed = true
		}
		if _, ok := tool["authorization"]; ok {
			tool["authorization"] = omitted
			changed = true
		}
		if value, ok := tool["server_url"]; ok {
			var serverURL string
			if json.Unmarshal(value, &serverURL) != nil {
				return nil, false
			}
			origin, err := json.Marshal(urlOrigin(serverURL))
			if err != nil {
				return nil, false
			}
			tool["server_url"] = origin
			changed = true
		}
		if value, ok := tool["headers"]; ok {
			var headers map[string]json.RawMessage
			if json.Unmarshal(value, &headers) != nil {
				return nil, false
			}
			for name := range headers {
				headers[name] = omitted
			}
			encoded, err := json.Marshal(headers)
			if err != nil {
				return nil, false
			}
			tool["headers"] = encoded
			changed = true
		}
		for _, key := range []string{"container", "environment"} {
			options, omittedSecrets, ok := omitDomainSecrets(tool[key])
			if !ok {
				return nil, false
			}
			if omittedSecrets {
				tool[key] = options
				changed = true
			}
		}
	}
	if !changed {
		return raw, true
	}
	encoded, err := json.Marshal(tools)
	if err != nil {
		return nil, false
	}
	return encoded, true
}

// omitDomainSecrets replaces the value of each domain secret in a container's options. It reports
// whether it replaced any, and false when it cannot read options that hold a network policy.
func omitDomainSecrets(raw json.RawMessage) (json.RawMessage, bool, bool) {
	var options map[string]json.RawMessage
	if json.Unmarshal(raw, &options) != nil || options["network_policy"] == nil {
		// A container's ID or a missing option holds no secret.
		return raw, false, true
	}
	var policy map[string]json.RawMessage
	if json.Unmarshal(options["network_policy"], &policy) != nil {
		return nil, false, false
	}
	if policy["domain_secrets"] == nil {
		return raw, false, true
	}
	var secrets []map[string]json.RawMessage
	if json.Unmarshal(policy["domain_secrets"], &secrets) != nil {
		return nil, false, false
	}
	for _, secret := range secrets {
		// The request checks take a null entry, which holds no secret.
		if secret != nil {
			secret["value"] = json.RawMessage(`"[omitted]"`)
		}
	}
	var err error
	if policy["domain_secrets"], err = json.Marshal(secrets); err != nil {
		return nil, false, false
	}
	if options["network_policy"], err = json.Marshal(policy); err != nil {
		return nil, false, false
	}
	encoded, err := json.Marshal(options)
	return encoded, err == nil, err == nil
}

// urlOrigin returns the scheme, host and port of a URL, or [omitted] when it has none.
func urlOrigin(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "[omitted]"
	}
	return parsed.Scheme + "://" + parsed.Host
}
