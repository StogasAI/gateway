package inputfiles

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"strings"
)

// ImageSquare is the side in pixels of the squares that measure an image. Claude and most open models read one
// token from each, and OpenAI's models 1.2 from each square of 32 pixels, which is a little less.
const ImageSquare = 28

// imageSquares counts the squares that cover an inline image, by the size that its first bytes state. It is 0 where they
// state none in a format that is read here, as for HEIC. No pixel is decoded.
func imageSquares(payload string) int {
	read := map[string]func(io.Reader) (image.Config, error){
		"image/gif": gif.DecodeConfig, "image/jpeg": jpeg.DecodeConfig, "image/png": png.DecodeConfig, "image/webp": webpSize,
	}[Sniff(payload)]
	if read == nil {
		return 0
	}
	size, err := read(base64.NewDecoder(base64.StdEncoding, strings.NewReader(payload)))
	if err != nil {
		return 0
	}
	return squares(size.Width) * squares(size.Height)
}

func squares(pixels int) int { return (pixels + ImageSquare - 1) / ImageSquare }

// webpSize reads the size of a WebP image from the first chunk of its container, in each of the format's three forms
// (https://www.rfc-editor.org/rfc/rfc9649).
func webpSize(file io.Reader) (image.Config, error) {
	const lossless = 25 // The bytes of the shortest form up to its size.
	head := make([]byte, 30)
	if _, err := io.ReadAtLeast(file, head, lossless); err != nil {
		return image.Config{}, err
	}
	switch string(head[12:16]) {
	case "VP8X":
		return image.Config{Width: 1 + uint24(head[24:]), Height: 1 + uint24(head[27:])}, nil
	case "VP8L":
		bits := int(binary.LittleEndian.Uint32(head[21:]))
		return image.Config{Width: 1 + bits&0x3fff, Height: 1 + bits>>14&0x3fff}, nil
	case "VP8 ":
		return image.Config{Width: int(binary.LittleEndian.Uint16(head[26:])) & 0x3fff, Height: int(binary.LittleEndian.Uint16(head[28:])) & 0x3fff}, nil
	}
	return image.Config{}, errors.New("no size")
}

func uint24(bytes []byte) int { return int(bytes[0]) | int(bytes[1])<<8 | int(bytes[2])<<16 }
