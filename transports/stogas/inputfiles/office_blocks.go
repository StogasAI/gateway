package inputfiles

import (
	"iter"
	"strings"
)

// officeTable collects the rows of a table in a document or on a slide.
type officeTable struct {
	rows [][]string
	row  []string
	cell []string
	open bool
}

// markdown renders the table with its first row as the header.
func (t *officeTable) markdown() string {
	width := 0
	for _, row := range t.rows {
		width = max(width, len(row))
	}
	if width == 0 {
		return ""
	}
	var b strings.Builder
	for i, row := range t.rows {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteByte('|')
		for column := range width {
			b.WriteByte(' ')
			if column < len(row) {
				b.WriteString(row[column])
			}
			b.WriteString(" |")
		}
		if i == 0 {
			b.WriteString("\n|" + strings.Repeat(" --- |", width))
		}
	}
	return b.String()
}

// officeBlocks turns the paragraphs and tables of a document part or a slide into blocks. Word,
// PowerPoint and OpenDocument name the elements differently and nest them the same way.
type officeBlocks struct {
	out *officeText
	// emit takes a finished block outside every table, in place of out.
	emit       func(text string, list bool)
	paragraphs []*officeParagraph
	tables     []*officeTable
}

type officeParagraph struct {
	text    strings.Builder
	heading int
	// id names the paragraph's list in a Word file.
	id string
	// label is the number or the dash of a list item, or the number of a heading.
	label string
	level int
	// breaks says that the paragraph of a Word file holds nothing but the end of a section, which Word does
	// not count in a list, and initial that it holds the drop capital of the next one.
	breaks, initial bool
}

func (b *officeBlocks) paragraph() *officeParagraph {
	if len(b.paragraphs) == 0 {
		return nil
	}
	return b.paragraphs[len(b.paragraphs)-1]
}

func (b *officeBlocks) startParagraph() *officeParagraph {
	paragraph := &officeParagraph{}
	b.paragraphs = append(b.paragraphs, paragraph)
	return paragraph
}

// text adds text to the open paragraph.
func (b *officeBlocks) text(text string) {
	if paragraph := b.paragraph(); paragraph != nil && b.out.hold(len(text)) {
		paragraph.text.WriteString(text)
	}
}

// bytes adds text to the open paragraph.
func (b *officeBlocks) bytes(text []byte) {
	if paragraph := b.paragraph(); paragraph != nil && b.out.hold(len(text)) {
		paragraph.text.Write(text)
	}
}

// endParagraph closes the open paragraph and places its text: in the open table cell, or as a
// block.
func (b *officeBlocks) endParagraph() {
	paragraph := b.paragraph()
	if paragraph == nil {
		return
	}
	b.paragraphs = b.paragraphs[:len(b.paragraphs)-1]
	text := strings.TrimSpace(paragraph.text.String())
	if text == "" {
		return
	}
	label := paragraph.label
	if label != "" {
		text = label + " " + text
	}
	if paragraph.heading > 0 {
		// A heading has no bullet.
		b.place(strings.Repeat("#", min(paragraph.heading, 6))+" "+strings.TrimPrefix(text, "- "), false)
		return
	}
	// A slide's outline levels show as indentation too, since a slide does not say which paragraphs
	// have bullets.
	b.place(strings.Repeat("  ", max(min(paragraph.level, 8), 0))+text, label != "")
}

func (b *officeBlocks) place(text string, list bool) {
	if len(b.tables) > 0 {
		if table := b.tables[len(b.tables)-1]; table.open {
			table.cell = append(table.cell, text)
		}
		return
	}
	if b.emit != nil {
		b.emit(text, list)
		return
	}
	b.out.block(text, list)
}

func (b *officeBlocks) startTable() { b.tables = append(b.tables, &officeTable{}) }

func (b *officeBlocks) table() *officeTable {
	if len(b.tables) == 0 {
		return nil
	}
	return b.tables[len(b.tables)-1]
}

// startCell opens a cell, which costs its separators even when it is empty.
func (b *officeBlocks) startCell() {
	if table := b.table(); table != nil && b.out.hold(4) {
		table.cell, table.open = nil, true
	}
}

// tableCell makes a text one cell of a table, which is one line.
var tableCell = strings.NewReplacer("\r\n", "<br>", "\n", "<br>", "\r", "<br>", "|", `\|`)

// endCell closes the open cell, whose paragraphs become one line.
func (b *officeBlocks) endCell() {
	if table := b.table(); table != nil && table.open {
		table.row, table.open = append(table.row, tableCell.Replace(strings.Join(table.cell, "<br>"))), false
	}
}

func (b *officeBlocks) endRow() {
	if table := b.table(); table != nil {
		table.rows, table.row = append(table.rows, table.row), nil
	}
}

// grid places a table whose cells are known. It takes no more rows than the text bound lets it.
func (b *officeBlocks) grid(rows iter.Seq[[]string]) {
	b.startTable()
	for row := range rows {
		for _, cell := range row {
			b.startCell()
			if b.out.hold(len(cell)) {
				b.place(cell, false)
			}
			b.endCell()
		}
		if b.endRow(); b.out.err != nil {
			break
		}
	}
	b.endTable()
}

// endTable places the table. One inside a cell of another becomes that cell's lines.
func (b *officeBlocks) endTable() {
	table := b.table()
	if table == nil {
		return
	}
	b.tables = b.tables[:len(b.tables)-1]
	if outer := b.table(); outer != nil && outer.open {
		for _, row := range table.rows {
			outer.cell = append(outer.cell, strings.Join(row, " | "))
		}
		return
	}
	b.place(table.markdown(), false)
}
