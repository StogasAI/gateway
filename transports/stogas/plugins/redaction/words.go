package redaction

// Random values and the names of source code use the same characters. The numbers below say how rare each
// letter is in a name, and how rare it is that one kind of character follows another, in quarters of a bit.
// They come from 780,000 names in 73,000 files of source code.

// letterRarity holds the letters from a to z.
var letterRarity = [26]int{15, 24, 18, 19, 12, 23, 22, 24, 16, 35, 26, 18, 20, 16, 16, 19, 32, 15, 15, 14, 20, 25, 27, 27, 24, 34}

const digitRarity, signRarity = 13, 2

// stepRarity holds a row for what comes before a character: nothing, a small letter, a capital, a digit or
// another sign. Its columns are the character itself, in the same order.
var stepRarity = [5][5]int{
	{0, 2, 6, 77, 77},
	{0, 1, 13, 26, 19},
	{0, 1, 10, 24, 26},
	{0, 11, 12, 3, 14},
	{0, 1, 13, 16, 20},
}

// nameScore returns how much likelier value is as a name than as a random value, in quarters of a bit.
func nameScore(value []byte) int {
	// A random value has an alphabet: the digits of a hexadecimal number, the digits and the letters of one
	// case, or those of both.
	const hexBits, oneCaseBits, bothCasesBits = 16, 21, 24
	small, capital, hex := false, false, true
	for _, character := range value {
		small = small || character >= 'a' && character <= 'z'
		capital = capital || isASCIIUpper(character)
		hex = hex && isJSONHex(character)
	}
	bits := oneCaseBits
	if small && capital {
		bits = bothCasesBits
	} else if hex {
		bits = hexBits
	}
	score, before := 0, 0
	for _, character := range value {
		kind, rarity := 4, signRarity
		switch {
		case isASCIILetter(character):
			kind, rarity = 1, letterRarity[lowerASCII(character)-'a']
			if small && isASCIIUpper(character) {
				kind = 2
			}
		case isASCIIDigit(character):
			if before == 3 {
				// A long number says nothing.
				continue
			}
			kind, rarity = 3, digitRarity
		}
		score += bits - stepRarity[before][kind] - rarity
		before = kind
	}
	return score
}

// madeOfWords reports whether value reads like the name of a variable or a constant, and not like a random
// choice of characters. It is one when the letters make it likelier as a name, or when they leave that open
// and most of them stand in runs of three and more. Measured on names with a digit and on random values with
// one, that keeps 85% of the names of 16 characters and more, and takes for a name 1 random value in 50 of
// 16 letters and digits, 1 in 125 of 22, and 1 in 700 of 32.
func madeOfWords(value []byte) bool {
	// A value with a lower score than open is random: 99.7% of the names without a digit have more.
	const open = -40
	score := nameScore(value)
	return score > 0 || score > open && wordRuns(value)
}
