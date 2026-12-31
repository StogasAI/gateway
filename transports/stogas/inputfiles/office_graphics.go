package inputfiles

import (
	"errors"
	"iter"
	"maps"
	"slices"
	"strings"
)

// graphic writes what a chart or a SmartArt diagram says that the part named owner shows. The element
// that shows it names a part of its own, which holds the text.
func (r *officeReader) graphic(owner string, token xmlToken, blocks *officeBlocks) error {
	id := token.prefixed("id")
	if string(token.name) == "relIds" {
		id = token.prefixed("dm")
	}
	relationships, err := r.relationships(owner)
	if err != nil {
		return err
	}
	read := r.chart
	switch relationships[id].kind {
	case "chart", "chartEx":
	case "diagramData":
		read = r.diagram
	default:
		return nil
	}
	part, err := r.part(relationships[id].target)
	if err != nil || part == nil {
		return embedded(err)
	}
	return embedded(read(part, blocks))
}

// embedded returns the error of a chart, a diagram or an object that ends the reading of its file, which
// still has its own text when that part cannot be read.
func embedded(err error) error {
	var capacity capacityError
	if err == errOfficeTooLarge || errors.As(err, &capacity) {
		return err
	}
	return nil
}

// chartSeries is a series of a chart, with its points by index.
type chartSeries struct {
	name   strings.Builder
	values map[int]string
	// sizes holds what the size of a bubble shows.
	sizes map[int]string
	// categories holds the labels of the points, or their x values, from the innermost level.
	categories []map[int]string
}

// chart writes the titles of a chart and a table of the values that it shows, which the file keeps
// beside the reference to their sheet. Office has two formats: that of 2007, and one for the kinds of
// charts that came later, such as a waterfall, whose series name their data by ID.
func (r *officeReader) chart(part *officeXML, blocks *officeBlocks) error {
	var series []*chartSeries
	byID := make(map[string]*chartSeries)
	// title is the chart's, and axes those of its axes, that of the categories first.
	var title strings.Builder
	var axes []*strings.Builder
	open := &chartSeries{}
	start := func(id string) error {
		open = &chartSeries{values: make(map[int]string), sizes: make(map[int]string)}
		series, byID[id] = append(series, open), open
		return r.keep(512)
	}
	// name takes the title or the name that is open, and points the values, which are the labels of a
	// category level while labels is true.
	var name *strings.Builder
	var points map[int]string
	labels := false
	// numbers says that the values are numbers, dates that these are dates, and date that the open one is,
	// whose index is index.
	numbers, dates, date, date1904 := false, false, false, false
	index := 0
	var text []byte
	err := part.each(func(token xmlToken) error {
		switch token.kind {
		case xmlStart:
			text = text[:0]
			switch element := string(token.name); element {
			case "extLst":
				// It holds the series that a filter hides.
				return part.skip()
			case "date1904":
				date1904 = token.attr("val") != "0" && token.attr("val") != "false"
			case "ser", "data":
				return start(token.attr("id"))
			case "series":
				// Its data comes before it, and its name before the ID of that.
				open = &chartSeries{}
			case "dataId":
				if named := byID[token.attr("val")]; named != nil && r.out.hold(open.name.Len()) {
					named.name.WriteString(open.name.String())
				}
			case "catAx", "dateAx", "valAx", "serAx", "axis":
				axes = append(axes, &strings.Builder{})
			case "title":
				if name = &title; len(axes) > 0 {
					name = axes[len(axes)-1]
				}
			case "tx":
				if owner := part.parent(token, 0); owner == "ser" || owner == "series" {
					name = &open.name
				}
			case "p", "br":
				if name != nil && name.Len() > 0 {
					name.WriteByte(' ')
				}
			case "cat", "xVal":
				labels = true
			case "strDim":
				// Other kinds hold IDs of places.
				labels = token.attr("type") == "cat"
			case "val", "yVal", "numDim":
				points, numbers = open.values, element == "numDim"
			case "bubbleSize":
				points = open.sizes
			case "strCache", "numCache", "strLit", "numLit", "lvl":
				// The newer format names the format of the numbers in the author's language, so it is left out.
				dates, numbers = false, numbers || strings.HasPrefix(element, "num")
				if labels {
					points = make(map[int]string)
					open.categories = append(open.categories, points)
					return r.keep(64)
				}
			case "pt":
				index, date = token.number("idx", 0), dates
				if format := token.attr("formatCode"); format != "" {
					date = dateFormat(format)
				}
			}
		case xmlText:
			text = append(text, token.text...)
		case xmlEnd:
			switch string(token.name) {
			case "formatCode":
				dates = dateFormat(string(text))
			case "v", "t":
				if name != nil {
					name.Write(text)
				}
			case "pt":
				value := strings.TrimSpace(string(text))
				if points == nil || value == "" {
					break
				}
				if numbers {
					value = shownValue(value, date, date1904)
				}
				points[index] = value
				return r.keep(len(value) + 64)
			case "cat", "xVal", "strDim", "val", "yVal", "numDim", "bubbleSize":
				labels, points, numbers = false, nil, false
			case "title", "tx":
				name = nil
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	line := func(text string) {
		if text = strings.TrimSpace(text); text != "" && blocks.out.hold(len(text)) {
			blocks.place(text, false)
		}
	}
	line(title.String())
	header := ""
	for i, axis := range axes {
		if i == 0 {
			header = strings.TrimSpace(axis.String())
		} else {
			line(axis.String())
		}
	}
	// Series with the same labels share a table.
	for len(series) > 0 {
		same := 1
		for same < len(series) && slices.EqualFunc(series[0].categories, series[same].categories, maps.Equal) {
			same++
		}
		blocks.grid(chartTable(header, series[:same]))
		series = series[same:]
	}
	return nil
}

// chartTable returns the rows of a table of series that have the same labels. Series without a point
// have none.
func chartTable(header string, series []*chartSeries) iter.Seq[[]string] {
	names, columns, found := []string{header}, []map[int]string(nil), make(map[int]bool)
	for _, one := range series {
		name := strings.TrimSpace(one.name.String())
		names, columns = append(names, name), append(columns, one.values)
		if len(one.sizes) > 0 {
			names, columns = append(names, strings.TrimSpace(name+" (size)")), append(columns, one.sizes)
		}
	}
	levels := series[0].categories
	for _, points := range slices.Concat(columns, levels) {
		for index := range points {
			found[index] = true
		}
	}
	return func(yield func([]string) bool) {
		if len(found) == 0 || !yield(names) {
			return
		}
		// An outer level names a range of points at its first one.
		outer := make([]string, len(levels))
		for _, index := range slices.Sorted(maps.Keys(found)) {
			var label []string
			for level, labels := range slices.Backward(levels) {
				text := labels[index]
				if level > 0 {
					if text == "" {
						text = outer[level]
					}
					outer[level] = text
				}
				if text != "" {
					label = append(label, text)
				}
			}
			row := append(make([]string, 0, len(columns)+1), strings.Join(label, " "))
			for _, points := range columns {
				row = append(row, points[index])
			}
			if !yield(row) {
				return
			}
		}
	}
}

// diagramNode is a shape of a SmartArt diagram.
type diagramNode struct {
	text     strings.Builder
	children []diagramLink
}

type diagramLink struct {
	to    string
	order int
}

// diagram writes the text of a SmartArt diagram as the list that its author edits.
func (r *officeReader) diagram(part *officeXML, blocks *officeBlocks) error {
	nodes := make(map[string]*diagramNode)
	root := ""
	var open *diagramNode
	inText := false
	err := part.each(func(token xmlToken) error {
		switch token.kind {
		case xmlStart:
			switch string(token.name) {
			case "extLst":
				return part.skip()
			case "pt":
				id := token.attr("modelId")
				open = &diagramNode{}
				if nodes[id] = open; token.attr("type") == "doc" {
					root = id
				}
				return r.keep(256)
			case "p", "br":
				if open != nil && open.text.Len() > 0 {
					open.text.WriteByte(' ')
				}
			case "t":
				inText = true
			case "cxn":
				// Links of other kinds lead to the shapes that lay the diagram out.
				kind := token.attr("type")
				if from := nodes[token.attr("srcId")]; from != nil && (kind == "" || kind == "parOf") {
					from.children = append(from.children, diagramLink{token.attr("destId"), token.number("srcOrd", 0)})
					return r.keep(128)
				}
			}
		case xmlText:
			if inText && open != nil {
				open.text.Write(token.text)
				return r.keep(len(token.text))
			}
		case xmlEnd:
			switch string(token.name) {
			case "t":
				inText = false
			case "pt":
				open = nil
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// The links are data of the file, so they can form a loop: each shape is written once.
	type shape struct {
		id    string
		level int
	}
	for left := []shape{{root, -1}}; len(left) > 0; {
		next := left[len(left)-1]
		left = left[:len(left)-1]
		node := nodes[next.id]
		if node == nil {
			continue
		}
		delete(nodes, next.id)
		if next.level >= 0 {
			paragraph := blocks.startParagraph()
			paragraph.label, paragraph.level = "-", next.level
			blocks.text(node.text.String())
			blocks.endParagraph()
		}
		slices.SortStableFunc(node.children, func(a, b diagramLink) int { return b.order - a.order })
		for _, child := range node.children {
			left = append(left, shape{child.to, next.level + 1})
		}
	}
	return nil
}
