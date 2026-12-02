package billing

import (
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5/pgtype"
)

// AzureDeployment is one deployment that an Azure account lists, as a gateway's discovery reports
// it: its lowercase resource ID and, trimmed, the model format, name and version and the SKU that
// it serves and its provisioning state, empty when Azure left one out.
type AzureDeployment struct {
	ID           string `json:"id"`
	ModelFormat  string `json:"modelFormat"`
	ModelName    string `json:"modelName"`
	ModelVersion string `json:"modelVersion"`
	SkuName      string `json:"skuName"`
	State        string `json:"state"`
}

// AzureDiscoveryResult is what a gateway's discovery of an Azure credential's targets found, as
// azure_save_discovery reads it: the targets, already encoded, every deployment that the account
// lists, and whether the account holds each account option that Azure reports.
type AzureDiscoveryResult struct {
	Bindings       json.RawMessage
	Deployments    []AzureDeployment
	AccountOptions map[string]bool
}

// parameters encodes a discovery for the database, as nulls when there is none.
func (d *AzureDiscoveryResult) parameters() (bindings, deployments, accountOptions pgtype.Text, err error) {
	if d == nil {
		return bindings, deployments, accountOptions, nil
	}
	if !json.Valid(d.Bindings) {
		return bindings, deployments, accountOptions, fmt.Errorf("%w: invalid Azure discovery", ErrGatewayUnavailable)
	}
	listed, options := d.Deployments, d.AccountOptions
	if listed == nil {
		listed = []AzureDeployment{}
	}
	if options == nil {
		options = map[string]bool{}
	}
	payload, err := json.Marshal(listed)
	if err != nil {
		return bindings, deployments, accountOptions, err
	}
	reported, err := json.Marshal(options)
	if err != nil {
		return bindings, deployments, accountOptions, err
	}
	return pgtype.Text{String: string(d.Bindings), Valid: true}, pgtype.Text{String: string(payload), Valid: true},
		pgtype.Text{String: string(reported), Valid: true}, nil
}
