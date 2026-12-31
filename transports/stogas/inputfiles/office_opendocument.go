package inputfiles

import (
	"bytes"
	"maps"
	"path"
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
	holds, lists, err := r.openDocumentBody(part)
	if err != nil {
		return 0, err
	}
	kind := map[string]officeKind{"text": officeDocument, "spreadsheet": officeSpreadsheet, "presentation": officePresentation}[holds]
	if kind == 0 {
		return 0, errOfficeUnreadable
	}
	if kind != declared {
		return kind, nil
	}
	var footers [][]string
	if kind == officeDocument {
		common := openDocumentLists{}
		var headers [][]string
		if headers, footers, err = r.openDocumentMargins(common); err != nil {
			return 0, err
		}
		for _, lines := range headers {
			r.margin("Header", lines)
		}
		// The two parts can give one name to lists of their own.
		maps.Copy(common, lists)
		lists = common
	}
	if err := r.openDocumentText(part, kind, lists, nil); err != nil {
		return 0, err
	}
	for _, lines := range footers {
		r.margin("Footer", lines)
	}
	// Nothing but the ends of the outer elements follows the body.
	return kind, part.each(func(xmlToken) error { return nil })
}

// openDocumentBody reads a part up to the one child of its body, which names what the file holds. It
// returns that name and the lists that the part defines.
func (r *officeReader) openDocumentBody(part *officeXML) (string, openDocumentLists, error) {
	lists, body := openDocumentLists{}, false
	for {
		token, err := part.next()
		if err != nil {
			return "", nil, err
		}
		if err := lists.take(token, r); err != nil {
			return "", nil, err
		}
		switch {
		case token.kind != xmlStart:
		case part.depth == 2:
			body = string(token.name) == "body"
		case part.depth == 3 && body:
			return string(token.name), lists, nil
		}
	}
}

// openDocumentMargins reads the page headers and page footers of a text document, which its page
// styles hold, and the lists that the part defines. A header or footer that a page style does not show
// is left out.
func (r *officeReader) openDocumentMargins(lists openDocumentLists) (headers, footers [][]string, err error) {
	part, err := r.part("styles.xml")
	if err != nil || part == nil {
		return nil, nil, err
	}
	err = part.each(func(token xmlToken) error {
		if err := lists.take(token, r); err != nil || token.kind != xmlStart {
			return err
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
		err := r.openDocumentText(part, officeDocument, lists, func(text string, _ bool) { lines = append(lines, text) })
		*into = append(*into, lines)
		return err
	})
	return headers, footers, err
}

// openDocumentLists holds the list styles of an OpenDocument file by name, with two more: that of the
// headings, and the one that is being read.
type openDocumentLists map[string]*[listLevels]listLevel

const headingListStyle, openListStyle = "\x00headings", "\x00open"

// take reads a token of a list style.
func (l openDocumentLists) take(token xmlToken, r *officeReader) error {
	if token.kind != xmlStart {
		return nil
	}
	switch string(token.name) {
	case "list-style", "outline-style":
		name := token.attr("name")
		if string(token.name) == "outline-style" {
			name = headingListStyle
		}
		levels := &[listLevels]listLevel{}
		l[name], l[openListStyle] = levels, levels
		return r.keep(1024)
	case "list-level-style-bullet", "list-level-style-image", "list-level-style-number", "outline-level-style":
		at := token.number("level", 0) - 1
		if levels := l[openListStyle]; levels != nil && at >= 0 && at < listLevels {
			levels[at] = openDocumentLevel(token, at)
		}
	}
	return nil
}

// openDocumentLevel reads a level of a list style.
func openDocumentLevel(token xmlToken, at int) listLevel {
	if name := string(token.name); name == "list-level-style-bullet" || name == "list-level-style-image" {
		return listLevel{format: "bullet", text: (*symbolFont)(nil).bullet(token.attr("bullet-char"))}
	}
	format := token.attr("num-format")
	level := listLevel{format: listFormat(format), start: token.number("start-value", 1), restart: -1}
	switch format {
	case "":
		level.format = "none"
	case "i":
		level.format = "lowerRoman"
	case "I":
		level.format = "upperRoman"
	case "a", "A":
		level.format = format
		if token.attr("num-letter-sync") == "true" {
			level.format = map[string]string{"a": "lowerLetter", "A": "upperLetter"}[format]
		}
	}
	// Newer files hold the whole label, and older ones what stands around the numbers of the last levels.
	if label := token.attr("num-list-format"); label != "" {
		level.text = openDocumentLevels.Replace(label)
		return level
	}
	var numbers []string
	for shown := min(max(token.number("display-levels", 1), 1), at+1); shown > 0; shown-- {
		numbers = append(numbers, string(rune(levelMark+at+2-shown)))
	}
	level.text = token.attr("num-prefix") + strings.Join(numbers, ".") + token.attr("num-suffix")
	return level
}

// openDocumentList is a list that is open. Its levels are nil for an unknown style.
type openDocumentList struct {
	style  string
	levels *[listLevels]listLevel
	// count is shared with the lists inside this one and those that continue it.
	count *listCount
}

// openDocumentText reads the element that just started, such as the body or a page header, up to
// its end. emit takes its blocks, in place of the file's text. kind is 0 for an embedded object.
func (r *officeReader) openDocumentText(part *officeXML, kind officeKind, styles openDocumentLists, emit func(text string, list bool)) error {
	blocks := &officeBlocks{out: &r.out, emit: emit}
	sheet := kind == officeSpreadsheet
	var row csvRow
	// rows and columns repeat the row or cell that is open.
	rows, columns := 1, 1
	cellValue, cellSet := "", false
	slides := 0
	// lists are the open lists, last the one that closed last, and byID the counts of those that others
	// can continue. item says that the next paragraph is the first of its item, whose number is number
	// unless that is negative.
	var lists []openDocumentList
	var last openDocumentList
	byID := make(map[string]*listCount)
	item, number := false, -1
	headings := &listCount{}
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
			switch name := string(token.name); name {
			// Deleted text, comments, a sheet's cell notes and the numbers that a file repeats for simple
			// readers are not the file's text.
			case "tracked-changes", "annotation", "forms", "number":
				if err := part.skip(); err != nil {
					return err
				}
			case "title", "desc":
				// A picture's alternative text. A field with the document's title and the title of a chart
				// have the same name.
				if bytes.HasPrefix(part.open[part.depth-1], []byte("svg:")) {
					if err := part.skip(); err != nil {
						return err
					}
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
			case "ruby-text":
				reading, err := part.text()
				if err != nil {
					return err
				}
				if reading = strings.TrimSpace(reading); reading != "" {
					blocks.text("(" + reading + ")")
				}
			case "object":
				// A sheet's charts show cells, which the text has.
				if kind == officeDocument || kind == officePresentation {
					if err := embedded(r.openDocumentObject(token.attr("href"), blocks)); err != nil {
						return err
					}
				}
			case "page":
				slides++
				notes = false
				r.out.title("Slide " + strconv.Itoa(slides))
			case "notes":
				notes = true
			case "h", "p":
				paragraph := blocks.startParagraph()
				var levels *[listLevels]listLevel
				count, level := headings, 0
				if name == "h" {
					paragraph.heading = repeated(token, "outline-level")
					if len(lists) == 0 && token.attr("is-list-header") != "true" {
						levels, level = styles[headingListStyle], min(paragraph.heading, listLevels)-1
					}
					number = token.number("start-value", number)
					if token.attr("restart-numbering") == "true" {
						headings.counted[level] = false
					}
				}
				if item {
					list := lists[len(lists)-1]
					levels, count, level = list.levels, list.count, min(len(lists), listLevels)-1
					paragraph.level = level
					if levels == nil {
						paragraph.label = "-"
					}
				}
				if levels != nil {
					if number >= 0 {
						count.restart(level, number)
					}
					if paragraph.label = count.next(levels, level); paragraph.label == "" {
						paragraph.level = 0
					}
				}
				item, number = false, -1
			case "list":
				list := openDocumentList{style: token.attr("style-name")}
				list.levels = styles[list.style]
				if len(lists) > 0 {
					outer := lists[len(lists)-1]
					if list.count = outer.count; list.style == "" {
						list.style, list.levels = outer.style, outer.levels
					}
				} else {
					switch {
					case list.style == "Outline":
						// LibreOffice's name for the numbers of the headings, which older files keep in lists.
						if list.count = headings; list.levels == nil {
							list.levels = styles[headingListStyle]
						}
					case token.attr("continue-numbering") == "true" && last.style == list.style:
						list.count = last.count
					}
					if id := token.attr("continue-list"); id != "" {
						list.count = byID[id]
					}
					if list.count == nil {
						list.count = &listCount{}
					}
					last = list
				}
				if id := token.attr("id"); id != "" {
					byID[id] = list.count
				}
				lists = append(lists, list)
				if err := r.keep(256); err != nil {
					return err
				}
			case "list-item":
				item, number = len(lists) > 0, token.number("start-value", -1)
			case "list-header":
				item = false
			case "s":
				blocks.text(strings.Repeat(" ", min(repeated(token, "c"), 1024)))
			case "tab":
				blocks.text("\t")
			case "line-break":
				blocks.text("\n")
			case "table":
				if sheet {
					r.out.title(strings.TrimSpace(token.attr("name")))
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
					cellValue, cellSet = shownNumber(token.attr("value")), true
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
				if len(lists) > 0 {
					lists = lists[:len(lists)-1]
				}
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

// openDocumentObject reads an object that a document embeds, such as a chart, whose titles and table of
// values it holds, or a formula, which it holds in the notation of LibreOffice too.
func (r *officeReader) openDocumentObject(name string, blocks *officeBlocks) error {
	part, err := r.part(strings.TrimPrefix(path.Clean("/"+name), "/") + "/content.xml")
	if err != nil || part == nil {
		return err
	}
	var root xmlToken
	for root.kind != xmlStart {
		if root, err = part.next(); err != nil {
			return err
		}
	}
	if string(root.name) != "math" {
		_, lists, err := r.openDocumentBody(part)
		if err != nil {
			return err
		}
		return r.openDocumentText(part, 0, lists, blocks.place)
	}
	return part.each(func(token xmlToken) error {
		if token.kind != xmlStart || string(token.name) != "annotation" {
			return nil
		}
		formula, err := part.text()
		if blocks.paragraph() == nil {
			blocks.startParagraph()
			defer blocks.endParagraph()
		}
		blocks.text(strings.TrimSpace(formula))
		return err
	})
}
