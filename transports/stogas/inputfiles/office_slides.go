package inputfiles

import (
	"slices"
	"strconv"
)

// presentation reads a PowerPoint file: each slide in the order of the slide list, with its
// speaker notes.
func (r *officeReader) presentation(main *officeXML, relationships map[string]officeRelationship) error {
	var slides []string
	err := main.each(func(token xmlToken) error {
		if start := token; start.kind == xmlStart && string(start.name) == "sldId" {
			if relationship, found := relationships[start.prefixed("id")]; found && relationship.kind == "slide" {
				slides = append(slides, relationship.target)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i, slide := range slides {
		r.out.block("## Slide "+strconv.Itoa(i+1), false)
		own, err := r.relationships(slide)
		if err != nil {
			return err
		}
		part, err := r.required(slide)
		if err != nil {
			return err
		}
		blocks := &officeBlocks{out: &r.out, emit: func(text string, _ bool) { r.out.line(text) }}
		if err := r.slidePart(part, blocks, "sldNum", "dt", "ftr"); err != nil {
			return err
		}
		notes, err := r.part(related(own, "notesSlide"))
		if err != nil {
			return err
		}
		if notes == nil {
			continue
		}
		first := true
		blocks.emit = func(text string, _ bool) {
			if first {
				r.out.line("Notes:")
				first = false
			}
			r.out.line(text)
		}
		// A notes page repeats the slide's image, number, date, header and footer.
		if err := r.slidePart(notes, blocks, "sldNum", "sldImg", "dt", "ftr", "hdr"); err != nil {
			return err
		}
	}
	return nil
}

// slidePart reads the paragraphs and tables of a slide or a notes page, except those of the
// placeholders whose types are left out.
func (r *officeReader) slidePart(part *officeXML, blocks *officeBlocks, leaveOut ...string) error {
	inText := false
	// The depth of the shape that is being read.
	shape := 0
	return part.each(func(token xmlToken) error {
		switch token.kind {
		case xmlStart:
			switch string(token.name) {
			case "Fallback":
				return part.skip()
			case "sp":
				shape = part.depth
			case "ph":
				// A shape names its placeholder before its text.
				if shape > 0 && slices.Contains(leaveOut, token.attr("type")) {
					rest := shape
					shape = 0
					return part.leave(rest)
				}
			case "p":
				blocks.startParagraph()
			case "pPr":
				if paragraph := blocks.paragraph(); paragraph != nil {
					paragraph.level, _ = strconv.Atoi(token.attr("lvl"))
				}
			case "t":
				inText = true
			case "br":
				blocks.text("\n")
			case "tbl":
				blocks.startTable()
			case "tc":
				blocks.startCell()
			}
		case xmlText:
			if inText {
				blocks.bytes(token.text)
			}
		case xmlEnd:
			switch string(token.name) {
			case "sp":
				shape = 0
			case "t":
				inText = false
			case "p":
				blocks.endParagraph()
			case "tc":
				blocks.endCell()
			case "tr":
				blocks.endRow()
			case "tbl":
				blocks.endTable()
			}
		}
		return nil
	})
}
