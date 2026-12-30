package inputfiles

import (
	"strconv"
	"strings"
)

// openDocument reads an OpenDocument file, whose content.xml holds a text document, a
// spreadsheet or a presentation.
func (r *officeReader) openDocument(declared officeKind) (officeKind, error) {
	part, err := r.required("content.xml")
	if err != nil {
		return 0, err
	}
	var kind officeKind
	body := false
	for kind == 0 {
		token, err := part.next()
		if err != nil {
			return 0, err
		}
		start := token
		switch {
		case start.kind != xmlStart:
		case part.depth == 2:
			body = string(start.name) == "body"
		case part.depth == 3 && body:
			// The body's one child names what the file holds.
			switch string(start.name) {
			case "text":
				kind = officeDocument
			case "spreadsheet":
				kind = officeSpreadsheet
			case "presentation":
				kind = officePresentation
			default:
				return 0, errOfficeUnreadable
			}
		}
	}
	if kind != declared {
		return kind, nil
	}
	var footers [][]string
	if kind == officeDocument {
		var headers [][]string
		if headers, footers, err = r.openDocumentMargins(); err != nil {
			return 0, err
		}
		for _, lines := range headers {
			r.margin("Header", lines)
		}
	}
	if err := r.openDocumentText(part, kind, nil); err != nil {
		return 0, err
	}
	for _, lines := range footers {
		r.margin("Footer", lines)
	}
	// Nothing but the ends of the outer elements follows the body.
	return kind, part.each(func(xmlToken) error { return nil })
}

// openDocumentMargins reads the page headers and page footers of a text document, which its page
// styles hold. One that a page style does not show is left out.
func (r *officeReader) openDocumentMargins() (headers, footers [][]string, err error) {
	part, err := r.part("styles.xml")
	if err != nil || part == nil {
		return nil, nil, err
	}
	err = part.each(func(token xmlToken) error {
		if token.kind != xmlStart {
			return nil
		}
		var into *[][]string
		switch string(token.name) {
		case "header", "header-left", "header-first":
			into = &headers
		case "footer", "footer-left", "footer-first":
			into = &footers
		default:
			return nil
		}
		if token.attr("display") == "false" {
			return part.skip()
		}
		var lines []string
		err := r.openDocumentText(part, officeDocument, func(text string, _ bool) { lines = append(lines, text) })
		*into = append(*into, lines)
		return err
	})
	return headers, footers, err
}

// openDocumentText reads the element that just started, such as the body or a page header, up to
// its end. emit takes its blocks, in place of the file's text.
func (r *officeReader) openDocumentText(part *officeXML, kind officeKind, emit func(text string, list bool)) error {
	blocks := &officeBlocks{out: &r.out, emit: emit}
	sheet := kind == officeSpreadsheet
	var row csvRow
	// rows and columns repeat the row or cell that is open.
	rows, columns := 1, 1
	cellValue, cellSet := "", false
	lists, slides := 0, 0
	item := false
	notes := false
	// note is the citation of the open footnote, footnotes the notes of the open paragraph, and
	// restore what takes blocks again after each open note.
	note := ""
	var footnotes []string
	var restore []func(string, bool)
	if kind == officePresentation {
		blocks.emit = func(text string, _ bool) { r.out.line(text) }
	}
	repeated := func(start xmlToken, name string) int { return max(start.number(name, 1), 1) }
	for depth := part.depth; part.depth >= depth; {
		token, err := part.next()
		if err != nil {
			return err
		}
		switch token.kind {
		case xmlStart:
			switch string(token.name) {
			// Deleted text, comments and a sheet's cell notes are not the file's text.
			case "tracked-changes", "annotation", "forms":
				if err := part.skip(); err != nil {
					return err
				}
			case "note-citation":
				// A footnote shows as its citation, and its text follows the paragraph.
				citation, err := part.text()
				if err != nil {
					return err
				}
				note = "[^" + strings.TrimSpace(citation) + "]"
				blocks.text(note)
			case "note-body":
				outer := blocks.emit
				blocks.emit = func(text string, _ bool) {
					if note != "" {
						text, note = note+": "+text, ""
					}
					footnotes = append(footnotes, text)
				}
				restore = append(restore, outer)
			case "page":
				slides++
				notes = false
				r.out.block("## Slide "+strconv.Itoa(slides), false)
			case "notes":
				notes = true
			case "h":
				paragraph := blocks.startParagraph()
				paragraph.heading = repeated(token, "outline-level")
			case "p":
				paragraph := blocks.startParagraph()
				if lists > 0 && item {
					paragraph.list, paragraph.level, item = true, lists-1, false
				}
			case "list":
				lists++
			case "list-item":
				item = true
			case "s":
				blocks.text(strings.Repeat(" ", min(repeated(token, "c"), 1024)))
			case "tab":
				blocks.text("\t")
			case "line-break":
				blocks.text("\n")
			case "table":
				if sheet {
					r.out.block("## "+strings.TrimSpace(token.attr("name")), false)
				} else {
					blocks.startTable()
				}
			case "table-row":
				rows = repeated(token, "number-rows-repeated")
			case "table-cell", "covered-table-cell":
				if !sheet {
					blocks.startCell()
					break
				}
				columns = repeated(token, "number-columns-repeated")
				cellValue, cellSet = "", false
				switch token.attr("value-type") {
				case "float", "percentage", "currency":
					cellValue, cellSet = token.attr("value"), true
				case "date":
					cellValue, cellSet = token.attr("date-value"), true
				case "boolean":
					cellValue, cellSet = strings.ToUpper(token.attr("boolean-value")), true
				}
				// The cell's paragraphs are its text, which a typed value replaces.
				blocks.startTable()
				blocks.startCell()
			}
		case xmlText:
			blocks.bytes(token.text)
		case xmlEnd:
			switch string(token.name) {
			case "note-body":
				blocks.emit, restore = restore[len(restore)-1], restore[:len(restore)-1]
			case "h", "p":
				if notes && blocks.paragraph() != nil && strings.TrimSpace(blocks.paragraph().text.String()) != "" {
					notes = false
					r.out.line("Notes:")
				}
				blocks.endParagraph()
				if len(blocks.paragraphs) == 0 && len(restore) == 0 {
					for _, text := range footnotes {
						blocks.place(text, false)
					}
					footnotes = nil
				}
			case "list":
				lists--
			case "list-item":
				item = false
			case "table":
				if !sheet {
					blocks.endTable()
				}
			case "table-row":
				if !sheet {
					blocks.endRow()
					break
				}
				cells := append([]string(nil), row.cells...)
				row.write(&r.out)
				// A repeated row with content writes again, within the text bound.
				for n := 1; n < rows && len(cells) > 0 && r.out.err == nil; n++ {
					row.cells = append(row.cells[:0], cells...)
					row.write(&r.out)
				}
			case "table-cell", "covered-table-cell":
				if !sheet {
					blocks.endCell()
					break
				}
				table := blocks.table()
				text := strings.Join(table.cell, "\n")
				blocks.tables = blocks.tables[:len(blocks.tables)-1]
				if cellSet {
					text = cellValue
				}
				at := row.next
				if text == "" {
					row.next = min(at+columns, officeColumns)
					break
				}
				for n := 0; n < columns && at+n < officeColumns; n++ {
					row.set(at+n, text)
				}
			}
		}
		if r.out.err != nil {
			return r.out.err
		}
	}
	return nil
}
