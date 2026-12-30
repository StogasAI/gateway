package redaction

import (
	"bytes"
	"unicode/utf8"
)

const (
	// columnDelimiters are what CSV, text with tabs and a Markdown table put between two cells.
	columnDelimiters = ",;\t|"
	// longestHeading and mostColumns bound what a heading can be, so that text is not read as one.
	longestHeading = 64
	mostColumns    = 1 << 10
)

// columnIndexes holds, for each delimiter, its place in columnDelimiters plus one, and 0 for other bytes.
var columnIndexes = func() (indexes [256]uint8) {
	for index := range len(columnDelimiters) {
		indexes[columnDelimiters[index]] = uint8(index) + 1
	}
	return indexes
}()

// tables reads the lines of a text for the headings of its columns. In a table only the heading says what
// a value is, however far below it and however wide the rows are.
type tables struct {
	// names returns a bit for each kind that a heading names.
	names func(heading []byte) uint64
	// at is how far the text was read, line where the line there starts, and word where the last word
	// before it ends.
	at, line, word int
	// quoted reports that a quoted cell holds the text at at.
	quoted  bool
	columns [len(columnDelimiters)]columns
}

// columns are the columns that one delimiter makes.
type columns struct {
	// count is how many delimiters the line has so far, and cell where the cell after the last one starts.
	count, cell int
	// width is how many delimiters every line of the table above this one has, or 0 when there is none,
	// and first where its first line starts, which has the headings.
	width, first int
	// headings holds what the headings name, by column, once a cell needed them.
	headings []uint64
	read     bool
	// ruled reports that a rule such as |---|---| tells the first line from a row.
	ruled bool
}

// heading is what the first line of a table says about the cells below it.
type heading struct {
	named     uint64
	delimiter byte
	ruled     bool
}

// heading returns the heading of the column of the value at start, when the value starts its cell.
func (t *tables) heading(text []byte, start int) heading {
	for ; t.at < start; t.at++ {
		switch character := text[t.at]; {
		case character == '\n':
			t.endLine(text)
		case character == '"':
			t.quoted = !t.quoted
		case isASCIIAlphanumeric(character) || character >= utf8.RuneSelf:
			t.word = t.at + 1
		case !t.quoted:
			if index := columnIndexes[character]; index > 0 {
				t.columns[index-1].count++
				t.columns[index-1].cell = t.at + 1
			}
		}
	}
	for index := range t.columns {
		column := &t.columns[index]
		if column.width == 0 || t.word > column.cell {
			continue
		}
		if !column.read {
			column.readHeadings(text, columnDelimiters[index], t.names)
		}
		if column.count < len(column.headings) && column.headings[column.count] != 0 {
			return heading{column.headings[column.count], columnDelimiters[index], column.ruled}
		}
	}
	return heading{}
}

// endLine starts the next line. A line with another count of a delimiter starts another table, and a rule
// such as |---|---| is a part of the table around it.
func (t *tables) endLine(text []byte) {
	line := bytes.TrimSpace(text[t.line:t.at])
	rule := t.word <= t.line && len(line) > 0
	for index := range t.columns {
		column := &t.columns[index]
		if rule {
			column.ruled = true
		} else if column.count != column.width {
			column.width, column.first, column.read, column.ruled = column.count, t.line, false, false
			if len(line) > 0 && bytes.IndexByte([]byte(":.!?,;"), line[len(line)-1]) >= 0 {
				// A sentence before the table, or an item of a list.
				column.width = 0
			}
		}
		column.count, column.cell = 0, t.at+1
	}
	t.line, t.quoted = t.at+1, false
}

// readHeadings reads what the cells of the first line name. A line of source code names nothing, as in
// "password, ok := accounts[user]", whose lines after it can have as many commas.
func (c *columns) readHeadings(text []byte, delimiter byte, names func([]byte) uint64) {
	c.headings, c.read = c.headings[:0], true
	cell, quoted := c.first, false
	for position := c.first; len(c.headings) < mostColumns; position++ {
		character := text[position]
		if character == '"' {
			quoted = !quoted
		}
		if character != '\n' && (character != delimiter || quoted) {
			continue
		}
		heading := uint64(0)
		if position-cell <= longestHeading {
			heading = names(text[cell:position])
		}
		if sourceCodeCell(text[cell:position]) {
			c.headings = c.headings[:0]
			return
		}
		c.headings = append(c.headings, heading)
		if character == '\n' {
			return
		}
		cell = position + 1
	}
}

// sourceCodeCell reports whether a cell holds an assignment, an index, a block or a call.
func sourceCodeCell(cell []byte) bool {
	if bytes.ContainsAny(cell, "=[]{}") {
		return true
	}
	call := bytes.IndexByte(cell, '(')
	return call > 0 && isIdentifierByte(cell[call-1])
}
