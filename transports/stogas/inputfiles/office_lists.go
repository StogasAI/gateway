package inputfiles

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// listLevels is how many levels a list can have: nine in Word and ten in OpenDocument.
const listLevels = 10

// listLevel says how a list labels its items on one level.
type listLevel struct {
	// format names the count as Word does, such as decimal or lowerRoman (listFormat). Any other name
	// counts in digits, but bullet and none show no count.
	format string
	// text is the label, in which the character levelMark+n stands for the count of level n, from 1.
	text  string
	start int
	// restart is the level, from 1, whose items start this one again, as do those above it. 0
	// stands for none, and a negative number for every level above.
	restart int
	// digits counts every level of the label in digits, as in a contract.
	digits bool
}

// levelMark comes before the characters that stand for the counts in a label. They are private in
// Unicode, and no symbol font of Windows has them.
const levelMark = 0xE000

// wordLevels and openDocumentLevels put those characters into a label in place of the names that the two
// formats have for a level, such as %1 and %1%.
var wordLevels, openDocumentLevels = levelMarks(9, ""), levelMarks(listLevels, "%")

func levelMarks(levels int, end string) *strings.Replacer {
	var names []string
	for level := 1; level <= levels; level++ {
		names = append(names, "%"+strconv.Itoa(level)+end, string(rune(levelMark+level)))
	}
	return strings.NewReplacer(names...)
}

// listCount holds the last number on each level of a list.
type listCount struct {
	numbers [listLevels]int
	counted [listLevels]bool
}

// next counts an item and returns its label, or "" for one that shows none.
func (c *listCount) next(levels *[listLevels]listLevel, level int) string {
	for i := range levels {
		switch {
		case i > level:
			if restart := levels[i].restart; restart < 0 || level < restart {
				c.counted[i] = false
			}
		case !c.counted[i]:
			// An item below a level without one shows that level's first number.
			c.numbers[i], c.counted[i] = levels[i].start, true
		case i == level:
			c.numbers[i]++
		}
	}
	// The label is what stands before, between and after the numbers of the levels that it shows. Without
	// the number of one of them, what follows it goes too, so that no two dots stand in a row.
	mark := func(character rune) bool { return character > levelMark && character <= levelMark+listLevels }
	var label strings.Builder
	text := levels[level].text
	if len(text) > 1<<10 {
		// Word takes 255 characters. Every item copies the label.
		return ""
	}
	for {
		at := strings.IndexFunc(text, mark)
		if at < 0 {
			label.WriteString(text)
			return strings.TrimSpace(label.String())
		}
		label.WriteString(text[:at])
		shown, size := utf8.DecodeRuneInString(text[at:])
		text = text[at+size:]
		number := ""
		if i := int(shown) - levelMark - 1; i <= level && levels[level].format != "none" {
			format := levels[i].format
			if levels[level].digits && format != "none" {
				format = "decimal"
			}
			number = listNumber(format, c.numbers[i])
		}
		if next := strings.IndexFunc(text, mark); number == "" && next >= 0 {
			text = text[next:]
		}
		label.WriteString(number)
	}
}

// restart lets the next item of a level have a number, and starts the levels below it again.
func (c *listCount) restart(level, number int) {
	c.numbers[level], c.counted[level] = number-1, true
}

// listAlphabets holds the signs with which lists of other languages count, by Word's name. A longer list
// goes on in digits.
var listAlphabets = map[string][]rune{
	"russianLower":         []rune("абвгдежзиклмнопрстуфхцчшщыэюя"),
	"russianUpper":         []rune("АБВГДЕЖЗИКЛМНОПРСТУФХЦЧШЩЫЭЮЯ"),
	"hebrew1":              []rune("אבגדהוזחטי"),
	"hebrew2":              []rune("אבגדהוזחטיכלמנסעפצקרשת"),
	"arabicAlpha":          []rune("أبتثجحخدذرزسشصضطظعغفقكلمنهوي"),
	"arabicAbjad":          []rune("أبجدهوزحطيكلمنسعفصقرشتثخذضظغ"),
	"thaiLetters":          []rune("กขคงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรลวศษสหฬอฮ"),
	"ganada":               []rune("가나다라마바사아자차카타파하"),
	"chosung":              []rune("ㄱㄴㄷㄹㅁㅂㅅㅇㅈㅊㅋㅌㅍㅎ"),
	"aiueoFullWidth":       []rune("アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン"),
	"irohaFullWidth":       []rune("イロハニホヘトチリヌルヲワカヨタレソツネナラムウヰノオクヤマケフコエテアサキユメミシヱヒモセスン"),
	"ideographTraditional": []rune("甲乙丙丁戊己庚辛壬癸"),
	"ideographZodiac":      []rune("子丑寅卯辰巳午未申酉戌亥"),
	// The signs of Chinese contracts and official letters.
	"ideographLegalTraditional": []rune("壹貳參肆伍陸柒捌玖"),
	"chineseLegalSimplified":    []rune("壹贰叁肆伍陆柒捌玖"),
	"decimalEnclosedCircle":     []rune("①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳"),
	"chineseCounting":           []rune("一二三四五六七八九十"),
}

var ideographDigits = strings.NewReplacer("0", "〇", "1", "一", "2", "二", "3", "三", "4", "四", "5", "五", "6", "六", "7", "七", "8", "八", "9", "九")

// listFormat returns the format that a file names or shows by a sample, such as а, б, .., аа, аб, ... (ru) or
// 001, 002, 003, ...
func listFormat(name string) string {
	switch name {
	case "chineseCountingThousand", "taiwaneseCounting", "taiwaneseCountingThousand", "japaneseCounting":
		return "chineseCounting"
	case "decimalEnclosedCircleChinese":
		return "decimalEnclosedCircle"
	case "aiueo", "iroha":
		return name + "FullWidth"
	case "decimalZero":
		return "01,"
	}
	signs, rest, sample := strings.Cut(name, ", .")
	// Other languages with the same first letters go on with others.
	if !sample || strings.HasSuffix(rest, ")") && !strings.HasSuffix(rest, "(ru)") {
		return name
	}
	signs = strings.ReplaceAll(signs, ", ", "")
	for _, format := range slices.Sorted(maps.Keys(listAlphabets)) {
		if signs != "" && strings.HasPrefix(string(listAlphabets[format]), signs) {
			return format
		}
	}
	return name
}

// listNumber writes a number as a list's format shows it, or in digits where that would be long.
func listNumber(format string, n int) string {
	if alphabet := listAlphabets[format]; n >= 1 && n <= len(alphabet) {
		return string(alphabet[n-1])
	}
	digits := strconv.Itoa(n)
	if strings.HasPrefix(format, "0") {
		for len(digits) < min(strings.IndexByte(format, ','), 5) {
			digits = "0" + digits
		}
	}
	switch format {
	case "none", "bullet":
		return ""
	case "ideographDigital", "taiwaneseDigital", "koreanDigital2", "japaneseDigitalTenThousand":
		return ideographDigits.Replace(digits)
	case "chineseCounting", "ideographLegalTraditional", "chineseLegalSimplified":
		if n < 1 || n > 99 {
			break
		}
		ten, tens, ones := "十", n/10, n%10
		if format != "chineseCounting" {
			ten = listNumber(format, tens) + "拾"
		} else if tens > 1 {
			ten = listNumber(format, tens) + ten
		}
		if ones > 0 {
			ten += listNumber(format, ones)
		}
		return ten
	case "lowerLetter", "upperLetter", "a", "A":
		// After z, Word counts aa, bb and cc, and OpenDocument, whose formats are a and A, aa, ab and ac.
		if n < 1 || n > 26*26 {
			break
		}
		last, before := (n-1)%26, (n-1)/26
		letters := string(rune('a' + last))
		if format == "a" || format == "A" {
			if before > 0 {
				letters = string(rune('a'+before-1)) + letters
			}
		} else {
			letters = strings.Repeat(letters, before+1)
		}
		if format == "upperLetter" || format == "A" {
			return strings.ToUpper(letters)
		}
		return letters
	case "lowerRoman", "upperRoman":
		if n < 1 || n >= 4000 {
			break
		}
		var roman strings.Builder
		for _, digit := range []struct {
			value int
			text  string
		}{{1000, "M"}, {900, "CM"}, {500, "D"}, {400, "CD"}, {100, "C"}, {90, "XC"}, {50, "L"}, {40, "XL"}, {10, "X"}, {9, "IX"}, {5, "V"}, {4, "IV"}, {1, "I"}} {
			for ; n >= digit.value; n -= digit.value {
				roman.WriteString(digit.text)
			}
		}
		if format == "lowerRoman" {
			return strings.ToLower(roman.String())
		}
		return roman.String()
	}
	return digits
}
