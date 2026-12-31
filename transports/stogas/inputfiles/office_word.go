package inputfiles

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// wordFile is a Word file with the paragraph styles and the lists that all of its parts share.
type wordFile struct {
	*officeReader
	styles map[string]wordStyle
	lists  map[string]*wordList
}

// wordDocument reads a Word document: its page headers, its body, the footnotes and endnotes that
// the body refers to, and its page footers. Comments are left out.
func (r *officeReader) wordDocument(name string, body *officeXML) error {
	relationships, err := r.relationships(name)
	if err != nil {
		return err
	}
	styles, err := r.wordStyles(related(relationships, "styles"))
	if err != nil {
		return err
	}
	lists, err := r.wordLists(related(relationships, "numbering"))
	if err != nil {
		return err
	}
	file := &wordFile{r, styles, lists}
	blocks := &officeBlocks{out: &r.out}
	if err := file.margins("Header", relationships, blocks); err != nil {
		return err
	}
	if err := file.text(name, body, blocks, ""); err != nil {
		return err
	}
	for _, notes := range []struct{ kind, mark string }{{"footnotes", "^"}, {"endnotes", "^e"}} {
		name := related(relationships, notes.kind)
		part, err := r.part(name)
		if err != nil {
			return err
		}
		if part == nil {
			continue
		}
		if err := file.text(name, part, blocks, notes.mark); err != nil {
			return err
		}
	}
	return file.margins("Footer", relationships, blocks)
}

// margins writes the page headers or the page footers, which are parts of their own.
func (w *wordFile) margins(label string, relationships map[string]officeRelationship, blocks *officeBlocks) error {
	kind := strings.ToLower(label)
	names := make(map[string]bool)
	for _, relationship := range relationships {
		if relationship.kind == kind {
			names[relationship.target] = true
		}
	}
	// header2.xml comes before header10.xml.
	ordered := slices.SortedFunc(maps.Keys(names), func(a, b string) int {
		return cmp.Or(len(a)-len(b), strings.Compare(a, b))
	})
	for _, name := range ordered {
		part, err := w.part(name)
		if err != nil {
			return err
		}
		if part == nil {
			continue
		}
		var lines []string
		blocks.emit = func(text string, _ bool) { lines = append(lines, text) }
		err = w.text(name, part, blocks, "")
		blocks.emit = nil
		if err != nil {
			return err
		}
		w.margin(label, lines)
	}
	return nil
}

// margin writes a page header or footer under its label. It can hold what no other line says,
// such as the sender of a letter or a contract's number. Sections and page styles hold copies of
// it, so each text is written once.
func (r *officeReader) margin(label string, lines []string) {
	text := label + ":\n" + strings.Join(lines, "\n")
	if len(lines) == 0 || r.margins[text] {
		return
	}
	if r.margins == nil {
		r.margins = make(map[string]bool)
	}
	r.margins[text] = true
	r.out.block(text, false)
}

// wordStyle is what a paragraph style says of its paragraphs. The style that it is based on
// decides what it does not say.
type wordStyle struct {
	based string
	// heading is a heading level from 1, 0 for other text, or -1 where the style does not say.
	heading int
	// list is the ID of the paragraphs' list, or "" where the style does not say, and level the
	// level in it, from 0, or -1. Word ignores the style that a level of the list names.
	list  string
	level int
}

func (s wordStyle) apply(paragraph *officeParagraph) {
	paragraph.heading, paragraph.id, paragraph.level = max(s.heading, 0), s.list, s.level
}

// wordStyles reads the paragraph styles by ID, and under "" the one of paragraphs that name none. Style
// IDs follow the language of the author's Word, while the names of the built-in styles do not.
func (r *officeReader) wordStyles(name string) (map[string]wordStyle, error) {
	styles := make(map[string]wordStyle)
	part, err := r.part(name)
	if err != nil || part == nil {
		return styles, err
	}
	id, standard := "", false
	style := wordStyle{}
	err = part.each(func(token xmlToken) error {
		if token.kind == xmlEnd && string(token.name) == "style" {
			if styles[id] = style; standard {
				styles[""] = style
			}
			return r.keep(256)
		}
		if token.kind != xmlStart {
			return nil
		}
		switch string(token.name) {
		case "pPrChange":
			return part.skip()
		case "style":
			id, style = token.attr("styleId"), wordStyle{heading: -1, level: -1}
			standard = token.attr("type") == "paragraph" && xmlTrue(token.attr("default"))
		case "name":
			name := strings.ToLower(token.attr("val"))
			if level, found := strings.CutPrefix(name, "heading "); found {
				if n, err := strconv.Atoi(level); err == nil && n >= 1 && n <= 9 {
					style.heading = n
				}
			} else if name == "title" {
				style.heading = 1
			}
		case "basedOn":
			style.based = token.attr("val")
		case "outlineLvl":
			// Level 9 is that of body text.
			if n := token.number("val", -1); n >= 0 && n <= 9 && style.heading < 0 {
				style.heading = (n + 1) % 10
			}
		case "numId":
			style.list = token.attr("val")
		case "ilvl":
			style.level = token.number("val", -1)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for id, style := range styles {
		for based, steps := style.based, 0; based != "" && steps < 16; steps++ {
			from := styles[based]
			if style.heading < 0 {
				style.heading = from.heading
			}
			if style.level < 0 {
				style.level = from.level
			}
			style.list = cmp.Or(style.list, from.list)
			based = from.based
		}
		styles[id] = style
	}
	return styles, nil
}

// wordList is a list of a Word file: the levels of its definition, with its own changes, and the
// count that it shares with every other list of that definition.
type wordList struct {
	levels [listLevels]listLevel
	count  *listCount
	// restarts holds the levels on which the first item of this list starts the count again.
	restarts [listLevels]bool
}

// wordLists reads the lists by the ID with which paragraphs name them.
func (r *officeReader) wordLists(name string) (map[string]*wordList, error) {
	part, err := r.part(name)
	if err != nil || part == nil {
		return nil, err
	}
	type definition struct {
		levels [listLevels]listLevel
		count  listCount
		// link names the list style that holds the levels instead.
		link string
	}
	definitions, styles := make(map[string]*definition), make(map[string]*definition)
	lists := make(map[string]*wordList)
	open, list := &definition{}, &wordList{}
	levels, level := &open.levels, 0
	var font *symbolFont
	err = part.each(func(token xmlToken) error {
		if token.kind == xmlEnd && string(token.name) == "lvl" {
			if now := &levels[level]; now.format == "bullet" {
				now.text = font.bullet(now.text)
			} else {
				now.text = wordLevels.Replace(font.text(now.text))
			}
		}
		if token.kind != xmlStart {
			return nil
		}
		value := token.attr("val")
		switch string(token.name) {
		case "Fallback":
			return part.skip()
		case "abstractNum":
			if err := r.keep(1024); err != nil {
				return err
			}
			open = &definition{}
			definitions[token.attr("abstractNumId")], levels = open, &open.levels
		case "styleLink":
			styles[value] = open
		case "numStyleLink":
			open.link = value
		case "num":
			if err := r.keep(1024); err != nil {
				return err
			}
			list = &wordList{count: &listCount{}}
			lists[token.attr("numId")], levels = list, &list.levels
		case "abstractNumId":
			if named := definitions[value]; named != nil {
				if linked := styles[named.link]; linked != nil {
					named = linked
				}
				list.levels, list.count = named.levels, &named.count
			}
		case "lvlOverride":
			level = min(max(token.number("ilvl", 0), 0), listLevels-1)
		case "startOverride":
			list.levels[level].start, list.restarts[level] = token.number("val", 0), true
		case "lvl":
			level = min(max(token.number("ilvl", 0), 0), listLevels-1)
			// A list that changes a level can say its start before.
			levels[level], font = listLevel{restart: -1, start: levels[level].start}, nil
		case "start":
			levels[level].start = token.number("val", 0)
		case "numFmt":
			if value == "custom" {
				value = token.attr("format")
			}
			levels[level].format = listFormat(value)
		case "lvlText":
			levels[level].text = value
		case "lvlRestart":
			levels[level].restart = token.number("val", -1)
		case "isLgl":
			levels[level].digits = value != "0" && value != "false"
		case "rFonts":
			font = symbolFonts[strings.ToLower(token.attr("ascii"))]
		}
		return nil
	})
	return lists, err
}

// label counts a paragraph in its list and returns its label. One of an unknown list has a dash.
func (w *wordFile) label(paragraph *officeParagraph) string {
	list := w.lists[paragraph.id]
	if list == nil {
		return "-"
	}
	level := min(max(paragraph.level, 0), listLevels-1)
	for above := range level + 1 {
		if list.restarts[above] {
			list.restarts[above], list.count.counted[above] = false, false
		}
	}
	return list.count.next(&list.levels, level)
}

// text reads the paragraphs and tables of the body, a page header or a page footer, or with a mark
// those of the footnotes or endnotes part, whose references have that mark.
func (w *wordFile) text(name string, part *officeXML, blocks *officeBlocks, mark string) error {
	formula := officeMath{blocks: blocks}
	inText := false
	// font is the symbol font of the open run, and reading the phonetic text above the open word.
	var font *symbolFont
	reading := ""
	// checked is the state of the open form check box, chosen the entry that the open drop-down list
	// shows, or -1 while it is unknown, and entry the next one that the list holds.
	checked := false
	chosen, entry := -1, 0
	// initial is a paragraph with a drop capital, which the next one goes on with. Without a next one, place
	// writes it.
	var initial *officeParagraph
	place := func() {
		if initial != nil {
			blocks.paragraphs, initial = append(blocks.paragraphs, initial), nil
			blocks.endParagraph()
		}
	}
	// note is the reference of the open footnote or endnote, whose blocks join into one.
	note := ""
	var noteText []string
	if mark != "" {
		blocks.emit = func(text string, _ bool) { noteText = append(noteText, text) }
		defer func() { blocks.emit = nil }()
	}
	err := part.each(func(token xmlToken) error {
		if token.kind == xmlStart {
			switch string(token.name) {
			// Deleted and moved-away text, the copy of a drawing for older readers, and the
			// earlier formatting of a tracked change are not the document's text.
			case "del", "moveFrom", "Fallback", "pPrChange", "rPrChange", "sectPr":
				// Among a paragraph's properties, the first two say that the end of the paragraph went,
				// and with it its number.
				if paragraph := blocks.paragraph(); paragraph != nil {
					switch name := string(token.name); {
					case name == "sectPr":
						paragraph.breaks = true
					case (name == "del" || name == "moveFrom") && part.parent(token, 0) == "rPr":
						paragraph.id = ""
					}
				}
				return part.skip()
			}
		}
		if formula.take(token) {
			return nil
		}
		switch token.kind {
		case xmlStart:
			switch string(token.name) {
			case "footnote", "endnote":
				// Separator lines are notes with a type.
				if kind := token.attr("type"); mark != "" && kind != "" && kind != "normal" {
					return part.skip()
				}
				note, noteText = "["+mark+token.attr("id")+"]", nil
			case "p":
				if initial != nil {
					blocks.paragraphs, initial = append(blocks.paragraphs, initial), nil
					blocks.paragraph().initial = false
				} else {
					blocks.startParagraph()
				}
				w.styles[""].apply(blocks.paragraph())
			case "framePr":
				if paragraph := blocks.paragraph(); paragraph != nil {
					paragraph.initial = token.attr("dropCap") == "drop" || token.attr("dropCap") == "margin"
				}
			case "pStyle":
				// A paragraph whose style the file lacks has the one of paragraphs that name none.
				if style, found := w.styles[token.attr("val")]; found && blocks.paragraph() != nil {
					style.apply(blocks.paragraph())
				}
			case "outlineLvl":
				if paragraph := blocks.paragraph(); paragraph != nil {
					if n := token.number("val", -1); n >= 0 && n < 9 {
						paragraph.heading = n + 1
					}
				}
			case "numId":
				if paragraph := blocks.paragraph(); paragraph != nil {
					paragraph.id = token.attr("val")
				}
			case "ilvl":
				if paragraph := blocks.paragraph(); paragraph != nil {
					paragraph.level = token.number("val", 0)
				}
			case "r":
				font = nil
				if paragraph := blocks.paragraph(); paragraph != nil {
					paragraph.breaks = false
				}
			case "rFonts":
				font = symbolFonts[strings.ToLower(token.attr("ascii"))]
			case "t":
				inText = true
			case "sym":
				if code, err := strconv.ParseUint(token.attr("char"), 16, 16); err == nil {
					blocks.text(symbolFonts[strings.ToLower(token.attr("font"))].text(string(rune(code))))
				}
			case "tab":
				blocks.text("\t")
			case "br", "cr":
				blocks.text("\n")
			case "noBreakHyphen":
				blocks.text("-")
			case "rt":
				var err error
				reading, err = part.text()
				return err
			case "textpath":
				// WordArt of older files, such as a watermark.
				blocks.text(token.attr("string"))
			case "checkBox":
				checked = false
			case "ddList":
				chosen, entry = -1, 0
			case "default", "checked":
				checked = token.attr("val") != "0" && token.attr("val") != "false"
				if chosen < 0 {
					chosen = token.number("val", 0)
				}
			case "result":
				chosen = token.number("val", 0)
			case "listEntry":
				if entry == max(chosen, 0) {
					blocks.text(token.attr("val"))
				}
				entry++
			case "footnoteReference":
				blocks.text("[^" + token.attr("id") + "]")
			case "endnoteReference":
				blocks.text("[^e" + token.attr("id") + "]")
			case "chart", "relIds":
				return w.graphic(name, token, blocks)
			case "tbl":
				place()
				blocks.startTable()
			case "tc":
				blocks.startCell()
			}
		case xmlText:
			if inText && font != nil {
				blocks.text(font.text(string(token.text)))
			} else if inText {
				blocks.bytes(token.text)
			}
		case xmlEnd:
			switch string(token.name) {
			case "t":
				inText = false
			case "ruby":
				if reading = strings.TrimSpace(reading); reading != "" {
					blocks.text("(" + reading + ")")
				}
			case "checkBox":
				if checked {
					blocks.text("☒")
				} else {
					blocks.text("☐")
				}
			case "p":
				paragraph := blocks.paragraph()
				if paragraph == nil {
					break
				}
				if paragraph.initial {
					initial, blocks.paragraphs = paragraph, blocks.paragraphs[:len(blocks.paragraphs)-1]
					break
				}
				if paragraph.id != "" && paragraph.id != "0" && !paragraph.breaks {
					if paragraph.label = w.label(paragraph); paragraph.label == "" {
						paragraph.level = 0
					}
				}
				blocks.endParagraph()
			case "tc":
				place()
				blocks.endCell()
			case "tr":
				blocks.endRow()
			case "tbl":
				blocks.endTable()
			case "footnote", "endnote":
				place()
				if mark != "" && note != "" && len(noteText) > 0 {
					w.out.block(note+": "+strings.Join(noteText, "\n"), false)
				}
				note = ""
			}
		}
		return w.out.err
	})
	place()
	return err
}
