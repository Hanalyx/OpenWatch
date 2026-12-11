package protectedmutation

import (
	"errors"
	"reflect"
	"time"
)

var ErrEvidenceUnavailable = errors.New("mutation: execution evidence unavailable")

// ownedCopy keeps nested maps, pointers and raw bytes out of returned display views.
func ownedCopy[T any](v T) (T, error) {
	var zero T
	budget := 16 << 20
	r, e := copyValue(reflect.ValueOf(v), 0, &budget)
	if e != nil {
		return zero, e
	}
	if !r.IsValid() {
		return zero, nil
	}
	out, ok := r.Interface().(T)
	if !ok {
		return zero, ErrEvidenceUnavailable
	}
	return out, nil
}
func copyValue(v reflect.Value, depth int, budget *int) (reflect.Value, error) {
	if !v.IsValid() {
		return v, nil
	}
	*budget -= 16
	if depth > 64 || *budget < 0 {
		return reflect.Value{}, ErrEvidenceUnavailable
	}
	if v.Type() == reflect.TypeFor[time.Time]() {
		return v, nil
	}
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return reflect.Zero(v.Type()), nil
		}
		item, e := copyValue(v.Elem(), depth+1, budget)
		if e != nil {
			return reflect.Value{}, e
		}
		r := reflect.New(v.Type()).Elem()
		r.Set(item)
		return r, nil
	case reflect.Pointer:
		if v.IsNil() {
			return reflect.Zero(v.Type()), nil
		}
		item, e := copyValue(v.Elem(), depth+1, budget)
		if e != nil {
			return reflect.Value{}, e
		}
		r := reflect.New(v.Type().Elem())
		r.Elem().Set(item)
		return r, nil
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type()), nil
		}
		if v.Len() > *budget || (v.Type().Elem().Kind() != reflect.Uint8 && v.Len() > *budget/16) {
			return reflect.Value{}, ErrEvidenceUnavailable
		}
		r := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		if v.Type().Elem().Kind() == reflect.Uint8 {
			*budget -= v.Len()
			if *budget < 0 {
				return reflect.Value{}, ErrEvidenceUnavailable
			}
			reflect.Copy(r, v)
			return r, nil
		}
		for i := 0; i < v.Len(); i++ {
			item, e := copyValue(v.Index(i), depth+1, budget)
			if e != nil {
				return reflect.Value{}, e
			}
			r.Index(i).Set(item)
		}
		return r, nil
	case reflect.Array:
		r := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			item, e := copyValue(v.Index(i), depth+1, budget)
			if e != nil {
				return reflect.Value{}, e
			}
			r.Index(i).Set(item)
		}
		return r, nil
	case reflect.Map:
		if v.IsNil() {
			return reflect.Zero(v.Type()), nil
		}
		if v.Type().Key().Kind() != reflect.String {
			return reflect.Value{}, ErrEvidenceUnavailable
		}
		if v.Len() > *budget/16 {
			return reflect.Value{}, ErrEvidenceUnavailable
		}
		r := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			*budget -= len(iter.Key().String())
			item, e := copyValue(iter.Value(), depth+1, budget)
			if e != nil {
				return reflect.Value{}, e
			}
			r.SetMapIndex(iter.Key(), item)
		}
		return r, nil
	case reflect.Struct:
		r := reflect.New(v.Type()).Elem()
		for i := 0; i < v.NumField(); i++ {
			if !r.Field(i).CanSet() || v.Type().Field(i).PkgPath != "" {
				return reflect.Value{}, ErrEvidenceUnavailable
			}
			item, e := copyValue(v.Field(i), depth+1, budget)
			if e != nil {
				return reflect.Value{}, e
			}
			r.Field(i).Set(item)
		}
		return r, nil
	case reflect.String:
		*budget -= v.Len()
		if *budget < 0 {
			return reflect.Value{}, ErrEvidenceUnavailable
		}
		return v, nil
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return v, nil
	default:
		return reflect.Value{}, ErrEvidenceUnavailable
	}
}
