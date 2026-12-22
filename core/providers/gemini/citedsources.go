package gemini

// citedAsWebPage gives a source of Google Maps or of a data store the form of a web page, so that a
// Chat Completions reply cites it with a title and an address too. Google's terms require a caller
// to show a place that Grounding with Google Maps cites. A document in a data store has a URI when
// it is a web page or a stored file, and only its resource name when it was written in.
func citedAsWebPage(chunk *GroundingChunk) *GroundingChunk {
	page := &GroundingChunkWeb{}
	switch {
	case chunk.Web != nil:
		return chunk
	case chunk.Maps != nil:
		page.URI, page.Title = chunk.Maps.URI, chunk.Maps.Title
	case chunk.RetrievedContext != nil:
		page.URI, page.Title = chunk.RetrievedContext.URI, chunk.RetrievedContext.Title
		if page.URI == "" {
			page.URI = chunk.RetrievedContext.DocumentName
		}
	}
	return &GroundingChunk{Web: page}
}
