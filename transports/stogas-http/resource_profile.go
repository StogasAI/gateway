package stogashttp

const (
	// Measured for the fleet's 16 GiB guest. Admission covers Go payloads and native owners. These
	// limits overlap; they are not independent physical memory partitions.
	DefaultGoMemoryLimitBytes       = int64(8 * 1024 * 1024 * 1024)
	DefaultPayloadMemoryBudgetBytes = int64(8 * 1024 * 1024 * 1024)
)
