package jqval

import "sort"

// Compare implements jq's total ordering for non-invalid values. Its primary
// use in the guard is string timestamp comparison and deterministic array
// sorting, but retaining the full order prevents validators from inventing a
// subtly different comparator at each call site.
func Compare(left, right Value) (int, error) {
	if left.kind == KindInvalid || right.kind == KindInvalid {
		return 0, ErrInvalidValue
	}
	leftRank, rightRank := kindRank(left), kindRank(right)
	if leftRank < rightRank {
		return -1, nil
	}
	if leftRank > rightRank {
		return 1, nil
	}
	switch left.kind {
	case KindNull:
		return 0, nil
	case KindBoolean:
		if left.boolean == right.boolean {
			return 0, nil
		}
		if !left.boolean {
			return -1, nil
		}
		return 1, nil
	case KindNumber:
		return left.number.Compare(right.number)
	case KindString:
		return compareStrings(left.text, right.text), nil
	case KindArray:
		limit := len(left.array)
		if len(right.array) < limit {
			limit = len(right.array)
		}
		for index := 0; index < limit; index++ {
			comparison, err := Compare(left.array[index], right.array[index])
			if err != nil || comparison != 0 {
				return comparison, err
			}
		}
		return compareInts(len(left.array), len(right.array)), nil
	case KindObject:
		leftKeys, _ := left.SortedObjectKeys()
		rightKeys, _ := right.SortedObjectKeys()
		limit := len(leftKeys)
		if len(rightKeys) < limit {
			limit = len(rightKeys)
		}
		for index := 0; index < limit; index++ {
			if comparison := compareStrings(leftKeys[index], rightKeys[index]); comparison != 0 {
				return comparison, nil
			}
		}
		if comparison := compareInts(len(leftKeys), len(rightKeys)); comparison != 0 {
			return comparison, nil
		}
		for index := range leftKeys {
			leftValue, _ := left.Field(leftKeys[index])
			rightValue, _ := right.Field(rightKeys[index])
			comparison, err := Compare(leftValue, rightValue)
			if err != nil || comparison != 0 {
				return comparison, err
			}
		}
		return 0, nil
	default:
		return 0, ErrInvalidValue
	}
}

func kindRank(value Value) int {
	switch value.kind {
	case KindNull:
		return 0
	case KindBoolean:
		if value.boolean {
			return 2
		}
		return 1
	case KindNumber:
		return 3
	case KindString:
		return 4
	case KindArray:
		return 5
	case KindObject:
		return 6
	default:
		return -1
	}
}

func compareStrings(left, right string) int {
	if left < right {
		return -1
	}
	if left > right {
		return 1
	}
	return 0
}

func compareInts(left, right int) int {
	if left < right {
		return -1
	}
	if left > right {
		return 1
	}
	return 0
}

// Sort returns a sorted copy using jq's ordering.
func Sort(values []Value) ([]Value, error) {
	result := append([]Value(nil), values...)
	var compareErr error
	sort.SliceStable(result, func(i, j int) bool {
		if compareErr != nil {
			return false
		}
		comparison, err := Compare(result[i], result[j])
		if err != nil {
			compareErr = err
			return false
		}
		return comparison < 0
	})
	if compareErr != nil {
		return nil, compareErr
	}
	return result, nil
}

// Unique implements jq's unique builtin: values are sorted using jq's total
// order and then adjacent equal values are collapsed. The input is untouched.
func Unique(values []Value) ([]Value, error) {
	sorted, err := Sort(values)
	if err != nil {
		return nil, err
	}
	if len(sorted) == 0 {
		return []Value{}, nil
	}
	result := []Value{sorted[0]}
	for _, value := range sorted[1:] {
		if !result[len(result)-1].Equal(value) {
			result = append(result, value)
		}
	}
	return result, nil
}
