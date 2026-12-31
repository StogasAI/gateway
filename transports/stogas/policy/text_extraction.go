package policy

import (
	"maps"
	"slices"
	"strings"
	_ "time/tzdata"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// TextExtraction maps a kind of file to its text extraction mode. A key is a family of files,
// text, office or pdf, or one media type that a family holds, such as text/csv, whose mode then
// decides for its files in place of the family's. A file that no key takes is not set, so a
// later family never applies to a policy that does not name it.
type TextExtraction map[string]string

// Text extraction modes, from the weakest to the strongest: a policy that sets a stronger one
// for a file overrides a weaker one, and off applies to a file that no policy sets.
const (
	// TextExtractionOff sends the file as a file, which only a deployment that reads it takes.
	TextExtractionOff = "off"
	// TextExtractionAuto turns a file into prompt text where the deployment does not read it,
	// or where input checks or redaction must read it.
	TextExtractionAuto = "auto"
	// TextExtractionAlways turns the file into prompt text.
	TextExtractionAlways = "always"
)

var textExtractionModes = []string{TextExtractionOff, TextExtractionAuto, TextExtractionAlways}

// strongerTextExtraction returns the stronger of two modes, where "" is none.
func strongerTextExtraction(a, b string) string {
	if slices.Index(textExtractionModes, b) > slices.Index(textExtractionModes, a) {
		return b
	}
	return a
}

// textExtractionUnits are the families of text extraction. Each combines on its own, so a
// requirement for one family leaves the default of another in place. A media type is a setting
// of its family.
const textExtractionUnits = permissionTextExtraction | permissionOfficeExtraction | permissionPDFExtraction

var textExtractionFamilyUnits = map[filetype.Family]Permission{
	filetype.Text:   permissionTextExtraction,
	filetype.Office: permissionOfficeExtraction,
	filetype.PDF:    permissionPDFExtraction,
}

// textExtractionFamily names the family that a key is or belongs to, or "" for a key that text
// extraction does not read.
func textExtractionFamily(key string) filetype.Family {
	if family := filetype.Family(key); textExtractionFamilyUnits[family] != 0 {
		return family
	}
	if !validMediaTypePattern(key) || strings.HasSuffix(key, "/*") {
		return ""
	}
	return filetype.FamilyOf(key)
}

// textExtractionUnit returns the unit of a key's family.
func textExtractionUnit(key string) Permission {
	return textExtractionFamilyUnits[textExtractionFamily(key)]
}

// set returns the mode that these settings alone give the files of a key: the key's own mode,
// or for a media type the mode of its family.
func (t TextExtraction) set(key string) (string, bool) {
	mode, ok := t[key]
	if !ok {
		if family := string(textExtractionFamily(key)); family != key {
			mode, ok = t[family]
		}
	}
	return mode, ok
}

// Mode returns the mode of a file, or TextExtractionOff where nothing sets one: the gateway
// changes no file unless a policy says so.
func (t TextExtraction) Mode(file filetype.Type) string {
	if mode, ok := t[file.MediaType]; ok {
		return mode
	}
	if mode, ok := t[string(file.Family)]; ok {
		return mode
	}
	return TextExtractionOff
}

// Extracts reports whether a file becomes prompt text wherever its deployment does not read it.
func (t TextExtraction) Extracts(file filetype.Type) bool {
	return file.Family != "" && t.Mode(file) != TextExtractionOff
}

func (t TextExtraction) units() Permission {
	var units Permission
	for key := range t {
		units |= textExtractionUnit(key)
	}
	return units
}

func (t TextExtraction) validate() error {
	if t == nil {
		return nil
	}
	if len(t) == 0 {
		return configError(`Add at least one kind of file, such as "pdf": "auto"`)
	}
	for _, key := range slices.Sorted(maps.Keys(t)) {
		if textExtractionFamily(key) == "" {
			return setting.At(key, `Use "text" | "office" | "pdf" or a lowercase media type that text extraction reads, such as "text/csv"`)
		}
		if err := setting.Choice(key, t[key], textExtractionModes...); err != nil {
			return err
		}
	}
	return nil
}

// TextExtraction returns the text extraction settings that apply as one set, which gives each file
// the strongest mode that any of them sets for it, or nil when none is set.
func (c *Config) TextExtraction() TextExtraction { return combineTextExtraction(c.processingParts()) }

// combineTextExtraction returns one set that gives each file the strongest mode that the parts
// set for it, or nil when they set none. A part's media type decides for its files in place of
// that part's family, so a key combines what each part gives the key's files, and the set shares
// a single part's settings.
func combineTextExtraction(parts []*Processing) TextExtraction {
	var sets []TextExtraction
	for _, part := range parts {
		if part != nil && part.TextExtraction != nil {
			sets = append(sets, part.TextExtraction)
		}
	}
	switch len(sets) {
	case 0:
		return nil
	case 1:
		return sets[0]
	}
	combined := TextExtraction{}
	for _, keys := range sets {
		for key := range keys {
			if _, done := combined[key]; done {
				continue
			}
			mode := ""
			for _, set := range sets {
				if own, ok := set.set(key); ok {
					mode = strongerTextExtraction(mode, own)
				}
			}
			combined[key] = mode
		}
	}
	return combined
}
