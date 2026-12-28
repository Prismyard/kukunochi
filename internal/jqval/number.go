package jqval

import (
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
)

var ErrNumber = errors.New("jqval: invalid number")

// NumberProvenance retains the distinction jq makes between a decNumber
// literal and a number produced by an arithmetic builtin. Literal/literal
// equality is decimal-exact; if either side is computed jq compares the
// binary64 result instead.
type NumberProvenance uint8

const (
	NumberLiteral NumberProvenance = iota + 1
	NumberComputed
)

const (
	numberFinite int8 = iota
	numberNaN
	numberPositiveInfinity
	numberNegativeInfinity
)

const jqMinimumExponent int64 = -1_147_483_646

// Number stores a JSON/decNumber literal without rounding it through float64.
// digits has no leading zero unless the coefficient is zero; exponent is the
// base-10 exponent applied to the integer coefficient.
type Number struct {
	valid      bool
	provenance NumberProvenance
	literal    string
	rendered   string
	negative   bool
	digits     string
	exponent   *big.Int
	special    int8
	binary64   float64
}

func NewLiteralNumber(literal string) (Number, error) {
	return parseNumber(literal, false)
}

// NewPythonNumber admits the three non-standard constants accepted by
// Python's json module. jq's JSON decoder does not call this constructor.
func NewPythonNumber(literal string) (Number, error) {
	return parseNumber(literal, true)
}

// NewJQSpecialNumber constructs the three non-finite spellings accepted by
// jq's input reader. They retain literal provenance, while infinity's cached
// arithmetic value is saturated to jq's finite binary64 ceiling.
func NewJQSpecialNumber(literal string) (Number, error) {
	switch literal {
	case "NaN":
		return Number{valid: true, provenance: NumberLiteral, literal: literal, rendered: literal,
			special: numberNaN, binary64: math.NaN()}, nil
	case "Infinity":
		return Number{valid: true, provenance: NumberLiteral, literal: literal, rendered: literal,
			special: numberPositiveInfinity, binary64: math.MaxFloat64}, nil
	case "-Infinity":
		return Number{valid: true, provenance: NumberLiteral, literal: literal, rendered: literal,
			negative: true, special: numberNegativeInfinity, binary64: -math.MaxFloat64}, nil
	default:
		return Number{}, ErrNumber
	}
}

func NewLiteralNumberFromInt64(value int64) Number {
	number, _ := NewLiteralNumber(strconv.FormatInt(value, 10))
	return number
}

func NewComputedNumber(value float64) Number {
	number := Number{
		valid:      true,
		provenance: NumberComputed,
		binary64:   value,
	}
	switch {
	case math.IsNaN(value):
		number.special = numberNaN
		number.literal = "NaN"
		number.rendered = "NaN"
	case math.IsInf(value, 1):
		number.special = numberPositiveInfinity
		number.literal = "Infinity"
		number.rendered = "Infinity"
	case math.IsInf(value, -1):
		number.special = numberNegativeInfinity
		number.literal = "-Infinity"
		number.rendered = "-Infinity"
	default:
		number.literal = strconv.FormatFloat(value, 'g', -1, 64)
		number.rendered = renderComputed(value)
		if value == 0 && math.Signbit(value) {
			number.rendered = "-0"
		}
	}
	return number
}

func renderComputed(value float64) string {
	abs := math.Abs(value)
	format := byte('f')

	if abs != 0 && (abs < 1e-4 || abs >= 1e16) {
		format = 'e'
	}
	return strconv.FormatFloat(value, format, -1, 64)
}

func parseNumber(literal string, allowPythonConstants bool) (Number, error) {
	switch literal {
	case "NaN", "Infinity", "-Infinity":
		if !allowPythonConstants {
			return Number{}, ErrNumber
		}
		value := math.NaN()
		special := numberNaN
		if literal == "Infinity" {
			value, special = math.Inf(1), numberPositiveInfinity
		} else if literal == "-Infinity" {
			value, special = math.Inf(-1), numberNegativeInfinity
		}
		return Number{valid: true, provenance: NumberLiteral, literal: literal, rendered: literal, special: special, binary64: value}, nil
	}
	if literal == "" {
		return Number{}, ErrNumber
	}
	index := 0
	negative := false
	if literal[index] == '-' {
		negative = true
		index++
		if index == len(literal) {
			return Number{}, ErrNumber
		}
	}
	integerStart := index
	if literal[index] == '0' {
		index++
		if index < len(literal) && literal[index] >= '0' && literal[index] <= '9' {
			return Number{}, ErrNumber
		}
	} else if literal[index] >= '1' && literal[index] <= '9' {
		for index < len(literal) && literal[index] >= '0' && literal[index] <= '9' {
			index++
		}
	} else {
		return Number{}, ErrNumber
	}
	integer := literal[integerStart:index]
	fraction := ""
	if index < len(literal) && literal[index] == '.' {
		index++
		fractionStart := index
		for index < len(literal) && literal[index] >= '0' && literal[index] <= '9' {
			index++
		}
		if fractionStart == index {
			return Number{}, ErrNumber
		}
		fraction = literal[fractionStart:index]
	}
	exponent := big.NewInt(-int64(len(fraction)))
	if index < len(literal) && (literal[index] == 'e' || literal[index] == 'E') {
		index++
		exponentStart := index
		if index < len(literal) && (literal[index] == '+' || literal[index] == '-') {
			index++
		}
		digitsStart := index
		for index < len(literal) && literal[index] >= '0' && literal[index] <= '9' {
			index++
		}
		if digitsStart == index || exponentStart == index {
			return Number{}, ErrNumber
		}
		parsed, ok := new(big.Int).SetString(literal[exponentStart:index], 10)
		if !ok {
			return Number{}, ErrNumber
		}
		exponent.Add(exponent, parsed)
	}
	if index != len(literal) {
		return Number{}, ErrNumber
	}
	digits := strings.TrimLeft(integer+fraction, "0")
	if digits == "" {
		digits = "0"
	}
	if !allowPythonConstants {

		digits, exponent = quantizeJQMinimumExponent(digits, exponent)
		adjusted := new(big.Int).Add(new(big.Int).Set(exponent), big.NewInt(int64(len(digits))-1))
		switch {
		case adjusted.Cmp(big.NewInt(999_999_999)) > 0:
			if digits == "0" {
				zero := "0e999999999"
				if negative {
					zero = "-" + zero
				}
				return parseNumber(zero, false)
			}
			value := math.MaxFloat64
			if negative {
				value = -value
			}
			return NewComputedNumber(value), nil
		}
	}
	binary64, _ := strconv.ParseFloat(literal, 64)

	if !allowPythonConstants && math.IsInf(binary64, 0) {
		binary64 = math.Copysign(math.MaxFloat64, binary64)
	}
	number := Number{
		valid:      true,
		provenance: NumberLiteral,
		literal:    literal,
		negative:   negative,
		digits:     digits,
		exponent:   exponent,
		binary64:   binary64,
	}
	number.rendered = renderDecimal(number)
	return number, nil
}

func quantizeJQMinimumExponent(digits string, exponent *big.Int) (string, *big.Int) {
	minimum := big.NewInt(jqMinimumExponent)
	if exponent.Cmp(minimum) >= 0 {
		return digits, exponent
	}
	shift := new(big.Int).Sub(new(big.Int).Set(minimum), exponent)
	width := big.NewInt(int64(len(digits)))
	if shift.Cmp(width) > 0 || digits == "0" {
		return "0", minimum
	}
	discard := int(shift.Int64())
	keep := len(digits) - discard
	coefficient := "0"
	if keep > 0 {
		coefficient = digits[:keep]
	}
	if digits[keep] >= '5' {
		coefficient = incrementDecimal(coefficient)
	}
	return coefficient, minimum
}

func incrementDecimal(digits string) string {
	result := []byte(digits)
	for index := len(result) - 1; index >= 0; index-- {
		if result[index] != '9' {
			result[index]++
			return string(result)
		}
		result[index] = '0'
	}
	return "1" + string(result)
}

func (n Number) Valid() bool                  { return n.valid }
func (n Number) Provenance() NumberProvenance { return n.provenance }
func (n Number) Literal() string              { return n.literal }
func (n Number) Render() string               { return n.rendered }
func (n Number) Float64() (float64, bool)     { return n.binary64, n.valid }
func (n Number) IsFinite() bool               { return n.valid && n.special == numberFinite }
func (n Number) IsNaN() bool                  { return n.valid && n.special == numberNaN }
func (n Number) IsInfinity() bool {
	return n.valid && (n.special == numberPositiveInfinity || n.special == numberNegativeInfinity)
}

func renderDecimal(n Number) string {
	if n.special != numberFinite {
		return n.literal
	}
	sign := ""
	if n.negative {
		sign = "-"
	}
	adjusted := new(big.Int).Add(new(big.Int).Set(n.exponent), big.NewInt(int64(len(n.digits))-1))
	if n.exponent.Sign() <= 0 && adjusted.Cmp(big.NewInt(-6)) >= 0 {
		point := new(big.Int).Add(new(big.Int).Set(n.exponent), big.NewInt(int64(len(n.digits))))
		if !point.IsInt64() {
			return n.literal
		}
		point64 := point.Int64()
		switch {
		case point64 > 0:
			position := int(point64)
			if position >= len(n.digits) {
				return sign + n.digits + strings.Repeat("0", position-len(n.digits))
			}
			return sign + n.digits[:position] + "." + n.digits[position:]
		default:
			return sign + "0." + strings.Repeat("0", int(-point64)) + n.digits
		}
	}
	mantissa := n.digits[:1]
	if len(n.digits) > 1 {
		mantissa += "." + n.digits[1:]
	}
	exponentSign := "+"
	if adjusted.Sign() < 0 {
		exponentSign = "-"
		adjusted.Abs(adjusted)
	}
	return sign + mantissa + "E" + exponentSign + adjusted.String()
}

func (n Number) Equal(other Number) bool {
	if !n.valid || !other.valid || n.special == numberNaN || other.special == numberNaN {
		return false
	}
	if n.provenance == NumberComputed || other.provenance == NumberComputed {
		return n.binary64 == other.binary64
	}
	comparison, ok := compareLiteralNumbers(n, other)
	return ok && comparison == 0
}

// Compare follows jq numeric ordering and returns -1, 0 or 1. jq orders NaN
// below every other number (while equality with NaN remains false).
func (n Number) Compare(other Number) (int, error) {
	if !n.valid || !other.valid {
		return 0, ErrNumber
	}
	if n.special == numberNaN {
		if other.special == numberNaN {
			return 0, nil
		}
		return -1, nil
	}
	if other.special == numberNaN {
		return 1, nil
	}
	if n.provenance == NumberComputed || other.provenance == NumberComputed {
		switch {
		case n.binary64 < other.binary64:
			return -1, nil
		case n.binary64 > other.binary64:
			return 1, nil
		default:
			return 0, nil
		}
	}
	comparison, ok := compareLiteralNumbers(n, other)
	if !ok {
		return 0, ErrNumber
	}
	return comparison, nil
}

func compareLiteralNumbers(left, right Number) (int, bool) {
	if left.special != numberFinite || right.special != numberFinite {
		if left.special == right.special {
			return 0, true
		}
		order := func(value int8) int {
			switch value {
			case numberNegativeInfinity:
				return -1
			case numberPositiveInfinity:
				return 1
			default:
				return 0
			}
		}
		leftOrder, rightOrder := order(left.special), order(right.special)
		if leftOrder < rightOrder {
			return -1, true
		}
		return 1, true
	}
	leftZero, rightZero := left.digits == "0", right.digits == "0"
	if leftZero && rightZero {
		return 0, true
	}
	if leftZero {
		if right.negative {
			return 1, true
		}
		return -1, true
	}
	if rightZero {
		if left.negative {
			return -1, true
		}
		return 1, true
	}
	if left.negative != right.negative {
		if left.negative {
			return -1, true
		}
		return 1, true
	}
	if left.exponent == nil || right.exponent == nil {
		return 0, false
	}
	leftAdjusted := new(big.Int).Add(new(big.Int).Set(left.exponent), big.NewInt(int64(len(left.digits))-1))
	rightAdjusted := new(big.Int).Add(new(big.Int).Set(right.exponent), big.NewInt(int64(len(right.digits))-1))
	comparison := 0
	switch leftAdjusted.Cmp(rightAdjusted) {
	case -1:
		comparison = -1
	case 1:
		comparison = 1
	default:
		width := len(left.digits)
		if len(right.digits) > width {
			width = len(right.digits)
		}
		for index := 0; index < width; index++ {
			leftDigit, rightDigit := byte('0'), byte('0')
			if index < len(left.digits) {
				leftDigit = left.digits[index]
			}
			if index < len(right.digits) {
				rightDigit = right.digits[index]
			}
			if leftDigit < rightDigit {
				comparison = -1
				break
			}
			if leftDigit > rightDigit {
				comparison = 1
				break
			}
		}
	}
	if left.negative {
		comparison = -comparison
	}
	return comparison, true
}

// FloorEqual models jq's `floor == .`: floor is a computed binary64 value,
// so a decimal literal just beyond binary64 precision may still compare equal.
func (n Number) FloorEqual() bool {
	return n.valid && n.special != numberNaN && math.Floor(n.binary64) == n.binary64
}

func (n Number) IsIntegralLiteral() bool {
	if !n.valid || n.special != numberFinite {
		return false
	}
	if n.provenance != NumberLiteral || n.exponent == nil {
		return math.Floor(n.binary64) == n.binary64
	}
	if n.digits == "0" || n.exponent.Sign() >= 0 {
		return true
	}
	required := new(big.Int).Neg(new(big.Int).Set(n.exponent))
	if required.Cmp(big.NewInt(int64(len(n.digits)))) > 0 || !required.IsInt64() {
		return false
	}
	for index := len(n.digits) - int(required.Int64()); index < len(n.digits); index++ {
		if n.digits[index] != '0' {
			return false
		}
	}
	return true
}

func (n Number) Abs() Number {
	if !n.valid || !n.negative {
		return n
	}
	if n.provenance == NumberComputed {
		return NewComputedNumber(math.Abs(n.binary64))
	}
	n.negative = false
	n.literal = strings.TrimPrefix(n.literal, "-")
	n.rendered = strings.TrimPrefix(n.rendered, "-")
	n.binary64 = math.Abs(n.binary64)
	if n.special == numberNegativeInfinity {
		n.special = numberPositiveInfinity
	}
	return n
}

// AddZero models the provenance-changing arithmetic used by the differential
// corpus and by jq filters that force binary64 computation.
func (n Number) AddZero() Number {
	if !n.valid {
		return Number{}
	}
	return NewComputedNumber(n.binary64 + 0)
}
