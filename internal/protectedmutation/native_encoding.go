package protectedmutation

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"time"

	"github.com/google/uuid"
)

// encodeNativeReturn is a stable encoding of returned Go values, not an engine
// wire document. Raw JSON is represented as bytes so whitespace is retained.
func encodeNativeReturn(value any) ([]byte, error) {
	v, e := nativeValue(reflect.ValueOf(value), 0)
	if e != nil {
		return nil, e
	}
	return json.Marshal(v)
}
func nativeValue(v reflect.Value, depth int) (any, error) {
	if depth > 64 {
		return nil, ErrEvidenceUnavailable
	}
	if !v.IsValid() {
		return nil, nil
	}
	if v.CanInterface() {
		if e, ok := v.Interface().(error); ok {
			return map[string]any{"engine_error": e.Error()}, nil
		}
	}
	if v.Type() == reflect.TypeFor[json.RawMessage]() {
		return map[string]any{"encoding": "raw_json_base64", "bytes": base64.StdEncoding.EncodeToString(v.Bytes())}, nil
	}
	if v.Type() == reflect.TypeFor[time.Time]() || v.Type() == reflect.TypeFor[uuid.UUID]() {
		return v.Interface(), nil
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return nil, nil
		}
		return nativeValue(v.Elem(), depth+1)
	case reflect.Struct:
		out := map[string]any{}
		typ := v.Type()
		for i := 0; i < v.NumField(); i++ {
			field := typ.Field(i)
			if field.PkgPath != "" {
				return nil, ErrEvidenceUnavailable
			}
			item, e := nativeValue(v.Field(i), depth+1)
			if e != nil {
				return nil, e
			}
			out[field.Name] = item
		}
		return out, nil
	case reflect.Map:
		if v.IsNil() {
			return nil, nil
		}
		if v.Type().Key().Kind() != reflect.String {
			return nil, ErrEvidenceUnavailable
		}
		out := map[string]any{}
		iter := v.MapRange()
		for iter.Next() {
			item, e := nativeValue(iter.Value(), depth+1)
			if e != nil {
				return nil, e
			}
			out[iter.Key().String()] = item
		}
		return out, nil
	case reflect.Slice:
		if v.IsNil() {
			return nil, nil
		}
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return v.Interface(), nil
		}
		fallthrough
	case reflect.Array:
		out := make([]any, v.Len())
		for i := 0; i < v.Len(); i++ {
			item, e := nativeValue(v.Index(i), depth+1)
			if e != nil {
				return nil, e
			}
			out[i] = item
		}
		return out, nil
	case reflect.Bool, reflect.String, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return v.Interface(), nil
	default:
		return nil, ErrEvidenceUnavailable
	}
}
