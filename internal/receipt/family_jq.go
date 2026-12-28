package receipt

import (
	"github.com/prismyard/kukunochi/internal/jqjson"
	"github.com/prismyard/kukunochi/internal/jqval"
)

type jqSubstrate struct{}

func (jqSubstrate) decode(raw []byte, duplicateFree bool) (any, error) {
	if duplicateFree {

		if _, err := jqjson.DecodeDuplicateFreeObject(raw); err != nil {
			return nil, err
		}
	}
	return jqjson.DecodeJQ(raw)
}

func (jqSubstrate) kind(raw any) jsonKind {
	value, ok := raw.(jqval.Value)
	if !ok {
		return jsonInvalid
	}
	switch value.Kind() {
	case jqval.KindNull:
		return jsonNull
	case jqval.KindBoolean:
		return jsonBoolean
	case jqval.KindNumber:
		return jsonNumber
	case jqval.KindString:
		return jsonString
	case jqval.KindArray:
		return jsonArray
	case jqval.KindObject:
		return jsonObject
	default:
		return jsonInvalid
	}
}

func (jqSubstrate) field(raw any, name string) (any, bool) {
	value, ok := raw.(jqval.Value)
	if !ok {
		return nil, false
	}
	field, ok := value.Field(name)
	return field, ok
}

func (jqSubstrate) keys(raw any) ([]string, bool) {
	value, ok := raw.(jqval.Value)
	if !ok {
		return nil, false
	}
	return value.ObjectKeys()
}

func (jqSubstrate) string(raw any) (string, bool) {
	value, ok := raw.(jqval.Value)
	if !ok {
		return "", false
	}
	return value.StringValue()
}

func (jqSubstrate) boolean(raw any) (bool, bool) {
	value, ok := raw.(jqval.Value)
	if !ok {
		return false, false
	}
	return value.BoolValue()
}

func (jqSubstrate) array(raw any) ([]any, bool) {
	value, ok := raw.(jqval.Value)
	if !ok {
		return nil, false
	}
	values, ok := value.ArrayValues()
	if !ok {
		return nil, false
	}
	result := make([]any, len(values))
	for index := range values {
		result[index] = values[index]
	}
	return result, true
}

func (jqSubstrate) equal(left, right any) bool {
	leftValue, leftOK := left.(jqval.Value)
	rightValue, rightOK := right.(jqval.Value)
	return leftOK && rightOK && leftValue.Equal(rightValue)
}

func (jqSubstrate) test(raw any, pattern string) (bool, error) {
	value, ok := raw.(jqval.Value)
	if !ok {
		return false, jqval.ErrInvalidValue
	}
	return value.Test(pattern)
}

func (jqSubstrate) numberIntegral(raw any) bool {
	value, ok := raw.(jqval.Value)
	if !ok {
		return false
	}
	number, ok := value.NumberValue()
	return ok && number.FloorEqual()
}

func (jqSubstrate) numberCompareInt(raw any, bound int64) (int, bool) {
	value, ok := raw.(jqval.Value)
	if !ok {
		return 0, false
	}
	number, ok := value.NumberValue()
	if !ok {
		return 0, false
	}
	comparison, err := number.Compare(jqval.NewLiteralNumberFromInt64(bound))
	return comparison, err == nil
}

func (jqSubstrate) numberEqualsComputedLength(raw any, length int) bool {
	value, ok := raw.(jqval.Value)
	if !ok {
		return false
	}
	number, ok := value.NumberValue()
	return ok && number.Equal(jqval.NewComputedNumber(float64(length)))
}

func (jqSubstrate) marshalCompactSorted(raw any) ([]byte, error) {
	value, ok := raw.(jqval.Value)
	if !ok {
		return nil, jqval.ErrInvalidValue
	}
	return jqjson.Marshal(value, jqjson.CompactSorted)
}

// ValidateSnapshot performs the complete five-family pair scan against the
// jq-compatible substrate shared with the rest of the native guard.
func ValidateSnapshot(snapshot RootSnapshot, policy ValidationPolicy) ValidationReport {
	return validateSnapshotWith(snapshot, policy, jqSubstrate{})
}

// ValidateSnapshotMemo repeats classification and aggregate validation of a
// freshly read snapshot, reusing only successful byte-identical pure pairs
// under the exact effective policy. A nil memo performs full validation.
func ValidateSnapshotMemo(snapshot RootSnapshot, policy ValidationPolicy, memo *PairMemo) ValidationReport {
	return validateSnapshotWithMemo(snapshot, policy, jqSubstrate{}, memo)
}
