package apk

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

// Android's compiled XML format, read just far enough to get the three
// attributes of the <manifest> element that identify a build.

const (
	chunkStringPool   = 0x0001
	chunkXML          = 0x0003
	chunkResourceMap  = 0x0180
	chunkStartElement = 0x0102

	attrVersionCode = 0x0101021b
	attrVersionName = 0x0101021c

	typeString = 0x03
	typeIntDec = 0x10
	typeIntHex = 0x11

	flagUTF8 = 1 << 8
)

type manifestInfo struct {
	pkg         string
	versionName string
	versionCode uint32
}

var errManifest = errors.New("not a compiled Android manifest")

func parseManifest(data []byte) (m manifestInfo, err error) {
	// Offsets come from the file; a truncated or hostile one must not panic.
	defer func() {
		if recover() != nil {
			err = errManifest
		}
	}()
	le := binary.LittleEndian
	if len(data) < 8 || le.Uint16(data) != chunkXML {
		return m, errManifest
	}
	var strs []string
	var resIDs []uint32
	str := func(i uint32) string {
		if int(i) < len(strs) {
			return strs[i]
		}
		return ""
	}
	for off := int(le.Uint16(data[2:])); off+8 <= len(data); {
		typ := le.Uint16(data[off:])
		headerSize := int(le.Uint16(data[off+2:]))
		size := int(le.Uint32(data[off+4:]))
		if size < 8 || off+size > len(data) {
			return m, errManifest
		}
		chunk := data[off : off+size]
		switch typ {
		case chunkStringPool:
			strs = parseStringPool(chunk)
		case chunkResourceMap:
			for p := headerSize; p+4 <= size; p += 4 {
				resIDs = append(resIDs, le.Uint32(chunk[p:]))
			}
		case chunkStartElement:
			// The first element is <manifest>.
			body := chunk[headerSize:]
			if str(le.Uint32(body[4:])) != "manifest" {
				return m, errManifest
			}
			attrStart := int(le.Uint16(body[8:]))
			attrSize := int(le.Uint16(body[10:]))
			attrCount := int(le.Uint16(body[12:]))
			seen := 0
			for i := 0; i < attrCount; i++ {
				a := body[attrStart+i*attrSize:]
				nameIdx := le.Uint32(a[4:])
				dataType := a[15]
				value := le.Uint32(a[16:])
				var resID uint32
				if int(nameIdx) < len(resIDs) {
					resID = resIDs[nameIdx]
				}
				switch {
				case resID == attrVersionCode && (dataType == typeIntDec || dataType == typeIntHex):
					m.versionCode = value
					seen |= 1
				case resID == attrVersionName && dataType == typeString:
					m.versionName = str(value)
					seen |= 2
				case resID == 0 && str(nameIdx) == "package" && dataType == typeString:
					m.pkg = str(value)
				}
			}
			if seen != 3 {
				return m, errors.New("manifest has no versionCode or versionName")
			}
			return m, nil
		}
		off += size
	}
	return m, errManifest
}

func parseStringPool(chunk []byte) []string {
	le := binary.LittleEndian
	count := int(le.Uint32(chunk[8:]))
	flags := le.Uint32(chunk[16:])
	start := int(le.Uint32(chunk[20:]))
	headerSize := int(le.Uint16(chunk[2:]))
	out := make([]string, count)
	for i := range out {
		p := start + int(le.Uint32(chunk[headerSize+4*i:]))
		if flags&flagUTF8 != 0 {
			// Two lengths, each one or two bytes: UTF-16 length, then bytes.
			if chunk[p]&0x80 != 0 {
				p++
			}
			p++
			n := int(chunk[p])
			p++
			if n&0x80 != 0 {
				n = (n&0x7f)<<8 | int(chunk[p])
				p++
			}
			out[i] = string(chunk[p : p+n])
		} else {
			n := int(le.Uint16(chunk[p:]))
			p += 2
			if n&0x8000 != 0 {
				n = (n&0x7fff)<<16 | int(le.Uint16(chunk[p:]))
				p += 2
			}
			units := make([]uint16, n)
			for j := range units {
				units[j] = le.Uint16(chunk[p+2*j:])
			}
			out[i] = string(utf16.Decode(units))
		}
	}
	return out
}
