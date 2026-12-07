package checkreuse

import (
	"errors"
	"os"
	"reflect"

	"github.com/prismyard/kukunochi/internal/state"
)

const indexSchema = "kuku.check-green-index.v1"

type Key struct {
	Tree            string `json:"tree"`
	PolicySHA256    string `json:"policy_sha256"`
	InputsSHA256    string `json:"inputs_sha256"`
	ToolchainSHA256 string `json:"toolchain_sha256"`
}

func (k Key) Digest() (string, error) {
	if !state.Hex(k.Tree, 40) || !state.Hex(k.PolicySHA256, 64) || !state.Hex(k.InputsSHA256, 64) || !state.Hex(k.ToolchainSHA256, 64) {
		return "", errors.New("green reuse key requires exact content, policy, input and toolchain digests")
	}
	raw, err := state.Encode(struct {
		Schema string `json:"schema"`
		Key    Key    `json:"key"`
	}{"kuku.check-green-key.v1", k})
	if err != nil {
		return "", err
	}
	return state.Digest(raw), nil
}

type index struct {
	Schema        string `json:"schema"`
	Key           Key    `json:"key"`
	ReceiptSHA256 string `json:"receipt_sha256"`
}

func Lookup(directory string, key Key) (string, bool, error) {
	digest, err := key.Digest()
	if err != nil {
		return "", false, err
	}
	raw, err := state.Read(directory, "key-"+digest+".json", 8192)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var v index
	if err := state.Decode(raw, &v); err != nil {
		return "", false, err
	}
	canonical, err := state.Encode(v)
	if err != nil || string(raw) != string(canonical) || v.Schema != indexSchema || !reflect.DeepEqual(v.Key, key) || !state.Hex(v.ReceiptSHA256, 64) {
		return "", false, errors.New("green reuse index binding differs")
	}
	return v.ReceiptSHA256, true, nil
}

func Publish(directory string, key Key, receiptSHA256 string) error {
	digest, err := key.Digest()
	if err != nil || !state.Hex(receiptSHA256, 64) {
		return errors.Join(err, errors.New("green reuse publication requires a receipt digest"))
	}
	store, err := state.OpenWriter(directory, nil)
	if err != nil {
		return err
	}
	defer store.Close()
	if _, found, err := Lookup(directory, key); err != nil || found {
		return err
	}
	raw, err := state.Encode(index{indexSchema, key, receiptSHA256})
	if err != nil {
		return err
	}
	if err := store.Publish("key-"+digest+".json", raw); err != nil {

		if errors.Is(err, os.ErrExist) {
			if _, found, readErr := Lookup(directory, key); readErr == nil && found {
				return nil
			}
		}
		return err
	}
	return nil
}

