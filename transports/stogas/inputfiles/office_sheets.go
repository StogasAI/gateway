package inputfiles

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// workbook reads an Excel file: each worksheet in the order of the workbook, as a heading with
// its name and the sheet's rows as CSV.
func (r *officeReader) workbook(name string, main *officeXML) error {
	relationships, err := r.relationships(name)
	if err != nil {
		return err
	}
	type sheet struct{ name, target string }
	var sheets []sheet
	date1904 := false
	err = main.each(func(token xmlToken) error {
		start, ok := token, token.kind == xmlStart
		if !ok {
			return nil
		}
		switch string(start.name) {
		case "workbookPr":
			date1904 = xmlTrue(start.attr("date1904"))
		case "sheet":
			// Chart sheets and macro sheets hold no cells.
			if relationship, found := relationships[start.prefixed("id")]; found && relationship.kind == "worksheet" {
				sheets = append(sheets, sheet{start.attr("name"), relationship.target})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	shared, err := r.sharedStrings(related(relationships, "sharedStrings"))
	if err != nil {
		return err
	}
	dates, err := r.dateStyles(related(relationships, "styles"))
	if err != nil {
		return err
	}
	for _, sheet := range sheets {
		r.out.title(strings.TrimSpace(sheet.name))
		part, err := r.required(sheet.target)
		if err != nil {
			return err
		}
		if err := r.worksheet(part, shared, dates, date1904); err != nil {
			return err
		}
		// The text boxes and diagrams of a sheet lie on a drawing. Its charts show cells, which the
		// text has.
		own, err := r.relationships(sheet.target)
		if err != nil {
			return err
		}
		drawing := related(own, "drawing")
		if part, err = r.part(drawing); err != nil {
			return err
		}
		if part == nil {
			continue
		}
		if err := r.slidePart(drawing, part, &officeBlocks{out: &r.out}, "chart"); err != nil {
			return err
		}
	}
	return nil
}

func xmlTrue(value string) bool { return value == "1" || value == "true" }

// sharedStrings reads the workbook's string table, which cells refer to by index.
func (r *officeReader) sharedStrings(name string) ([]string, error) {
	part, err := r.part(name)
	if err != nil || part == nil {
		return nil, err
	}
	var table []string
	var item strings.Builder
	inText := false
	err = part.each(func(token xmlToken) error {
		switch token.kind {
		case xmlStart:
			switch string(token.name) {
			case "si":
				item.Reset()
			case "rPh":
				// Phonetic readings repeat the text in another script.
				return part.skip()
			case "t":
				inText = true
			}
		case xmlText:
			if inText {
				item.Write(token.text)
			}
		case xmlEnd:
			switch string(token.name) {
			case "t":
				inText = false
			case "si":
				if err := r.keep(item.Len() + 16); err != nil {
					return err
				}
				table = append(table, item.String())
			}
		}
		return nil
	})
	return table, err
}

// dateStyles reports, for each cell format of the workbook, whether it shows a number as a date
// or a time. A cell names its format by index.
func (r *officeReader) dateStyles(name string) ([]bool, error) {
	part, err := r.part(name)
	if err != nil || part == nil {
		return nil, err
	}
	custom := make(map[string]bool)
	var dates []bool
	inFormats := false
	err = part.each(func(token xmlToken) error {
		switch token.kind {
		case xmlStart:
			switch string(token.name) {
			case "numFmt":
				custom[token.attr("numFmtId")] = dateFormat(token.attr("formatCode"))
			case "cellXfs":
				inFormats = true
			case "xf":
				if inFormats {
					id := token.attr("numFmtId")
					date, found := custom[id]
					if !found {
						n, _ := strconv.Atoi(id)
						// The built-in date and time formats, with those of East Asian locales.
						date = n >= 14 && n <= 22 || n >= 27 && n <= 36 || n >= 45 && n <= 47 || n >= 50 && n <= 58
					}
					dates = append(dates, date)
				}
			}
		case xmlEnd:
			if string(token.name) == "cellXfs" {
				inFormats = false
			}
		}
		return nil
	})
	return dates, err
}

// dateFormat reports whether a number format code shows a date or a time: one with a date or
// time letter outside quoted text, escaped characters and bracketed sections. An elapsed time,
// such as [h]:mm, counts hours rather than naming a moment and stays a number.
func dateFormat(code string) bool {
	for i := 0; i < len(code); i++ {
		switch c := code[i]; c {
		case '"':
			end := strings.IndexByte(code[i+1:], '"')
			if end < 0 {
				return false
			}
			i += end + 1
		case '\\', '_', '*':
			i++
		case '[':
			end := strings.IndexByte(code[i:], ']')
			if end < 0 {
				return false
			}
			if section := strings.ToLower(code[i+1 : i+end]); section != "" && strings.Trim(section, "hms") == "" {
				return false
			}
			i += end
		case 'y', 'Y', 'm', 'M', 'd', 'D', 'h', 'H', 's', 'S':
			return true
		}
	}
	return false
}

// excelDate writes a serial date as ISO 8601: a date, a time of day, or both. It reports false
// for a number outside the calendar that Excel shows.
func excelDate(serial float64, date1904 bool) (string, bool) {
	if math.IsNaN(serial) || serial < 0 || serial >= 2958466 {
		return "", false
	}
	days := math.Floor(serial)
	seconds := math.Round((serial - days) * 86400)
	if seconds >= 86400 {
		days, seconds = days+1, 0
	}
	// Day 1 is January 1, 1900, and day 60 is a February 29 that 1900 did not have, so later
	// days count from December 30, 1899.
	epoch := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	switch {
	case date1904:
		epoch = time.Date(1904, 1, 1, 0, 0, 0, 0, time.UTC)
	case days < 60:
		epoch = time.Date(1899, 12, 31, 0, 0, 0, 0, time.UTC)
	}
	moment := epoch.AddDate(0, 0, int(days)).Add(time.Duration(seconds) * time.Second)
	switch {
	case days == 0 && !date1904:
		return moment.Format("15:04:05"), true
	case seconds == 0:
		return moment.Format("2006-01-02"), true
	}
	return moment.Format("2006-01-02T15:04:05"), true
}

// shownValue returns the number of a cell or of a point in a chart as text: as a date where its format shows
// one.
func shownValue(text string, date, date1904 bool) string {
	if date {
		if serial, err := strconv.ParseFloat(text, 64); err == nil {
			if shown, ok := excelDate(serial, date1904); ok {
				return shown
			}
		}
	}
	return shownNumber(text)
}

// shownNumber returns a number of a file with the 15 digits that Excel shows at most. Files hold 17, so that
// 8.2 is 8.1999999999999993 in them. A whole number stays as it is, because the ID that another program
// wrote can have more digits.
func shownNumber(text string) string {
	if !strings.ContainsAny(text, "eE") && (len(text) <= 16 || !strings.Contains(text, ".")) {
		return text
	}
	number, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsInf(number, 0) {
		return text
	}
	number, _ = strconv.ParseFloat(strconv.FormatFloat(number, 'e', 14, 64), 64)
	format := byte('f')
	if size := math.Abs(number); size >= 1e21 || size > 0 && size < 1e-6 {
		format = 'e'
	}
	return strconv.FormatFloat(number, format, -1, 64)
}

// csvRow collects the cells of a sheet's row by column.
type csvRow struct {
	cells []string
	next  int
}

// set places a value in a column. A column past the widest sheet is dropped.
func (r *csvRow) set(column int, value string) {
	r.next = column + 1
	if value == "" || column < 0 || column >= officeColumns {
		return
	}
	for len(r.cells) <= column {
		r.cells = append(r.cells, "")
	}
	r.cells[column] = value
}

// write writes the row as a line of CSV (RFC 4180) and empties it. An empty row writes nothing.
// Cells can share one long string, so the line stops at the text bound before it is built.
func (r *csvRow) write(out *officeText) {
	cells := r.cells
	r.cells, r.next = r.cells[:0], 0
	if len(cells) == 0 || out.err != nil {
		return
	}
	var line strings.Builder
	for i, cell := range cells {
		if line.Len()+len(cell) > officeTextBytes {
			out.err = errOfficeTooLarge
			return
		}
		if i > 0 {
			line.WriteByte(',')
		}
		if strings.ContainsAny(cell, ",\"\r\n") || cell != strings.TrimSpace(cell) {
			line.WriteString(`"` + strings.ReplaceAll(cell, `"`, `""`) + `"`)
		} else {
			line.WriteString(cell)
		}
	}
	out.line(line.String())
}

// column reads the column of a cell reference such as BC12, from 0, or -1 without one.
func column(reference string) int {
	n := 0
	for i := 0; i < len(reference); i++ {
		c := reference[i] | 0x20
		if c < 'a' || c > 'z' {
			break
		}
		if n = n*26 + int(c-'a') + 1; n > officeColumns {
			return officeColumns
		}
	}
	return n - 1
}

// worksheet writes the rows of a sheet. A cell shows the value that Excel stored for it: a
// formula's last result, and a date or time where the cell's format shows one.
func (r *officeReader) worksheet(part *officeXML, shared []string, dates []bool, date1904 bool) error {
	var row csvRow
	var value strings.Builder
	var kind string
	style, at := 0, 0
	// capture is 1 inside a cell's v element and 2 inside the t elements of its inline string.
	capture := 0
	inline := false
	return part.each(func(token xmlToken) error {
		switch token.kind {
		case xmlStart:
			switch string(token.name) {
			case "c":
				kind = token.attr("t")
				style, _ = strconv.Atoi(token.attr("s"))
				if at = column(token.attr("r")); at < 0 {
					at = row.next
				}
				value.Reset()
			case "v":
				capture = 1
			case "is":
				inline = true
			case "rPh":
				return part.skip()
			case "t":
				if inline {
					capture = 2
				}
			}
		case xmlText:
			if capture != 0 {
				if value.Len()+len(token.text) > officeTextBytes {
					return errOfficeTooLarge
				}
				value.Write(token.text)
			}
		case xmlEnd:
			switch string(token.name) {
			case "v", "t":
				capture = 0
			case "is":
				inline = false
			case "c":
				text := value.String()
				switch kind {
				case "s":
					text = ""
					if i, err := strconv.Atoi(strings.TrimSpace(value.String())); err == nil && i >= 0 && i < len(shared) {
						text = shared[i]
					}
				case "b":
					if text == "1" {
						text = "TRUE"
					} else if text == "0" {
						text = "FALSE"
					}
				case "", "n":
					date := style >= 0 && style < len(dates) && dates[style]
					text = shownValue(text, date, date1904)
				}
				row.set(at, text)
			case "row":
				// The text bound stops the sheet at once: every further row could copy a
				// shared string again.
				row.write(&r.out)
				return r.out.err
			}
		}
		return nil
	})
}
