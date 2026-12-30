package inputfiles

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color/palette"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"reflect"
	"strings"
	"testing"
)

// imageFile encodes an image of the size.
func imageFile(t *testing.T, encode func(io.Writer, image.Image) error, width, height int) string {
	t.Helper()
	var file bytes.Buffer
	if err := encode(&file, image.NewPaletted(image.Rect(0, 0, width, height), palette.Plan9)); err != nil {
		t.Fatal(err)
	}
	return file.String()
}

func asJPEG(file io.Writer, picture image.Image) error { return jpeg.Encode(file, picture, nil) }
func asGIF(file io.Writer, picture image.Image) error  { return gif.Encode(file, picture, nil) }

// An image counts by the pixels that its header states, whatever its format and however many bytes it has. One whose
// header is cut off, wrong or of a format that is not read here has no size.
func TestAnImageCountsByItsPixels(t *testing.T) {
	photo := imageFile(t, asJPEG, 1000, 600)
	thumbnail := "Exif\x00\x00" + imageFile(t, asJPEG, 160, 96)
	size := len(thumbnail) + 2
	for name, test := range map[string]struct {
		file string
		want int
	}{
		"PNG":                    {imageFile(t, png.Encode, 1000, 600), 36 * 22},
		"PNG of one pixel":       {imageFile(t, png.Encode, 1, 1), 1},
		"PNG of whole squares":   {imageFile(t, png.Encode, 56, 28), 2},
		"PNG of one pixel more":  {imageFile(t, png.Encode, 57, 29), 6},
		"JPEG":                   {photo, 36 * 22},
		"JPEG with a preview":    {photo[:2] + "\xff\xe1" + string([]byte{byte(size >> 8), byte(size)}) + thumbnail + photo[2:], 36 * 22},
		"progressive JPEG":       {"\xff\xd8\xff\xc2\x00\x11\x08\x02\x58\x03\xe8\x03\x01\x22\x00\x02\x11\x01\x03\x11\x01\xff\xda\x00\x02", 36 * 22},
		"GIF":                    {imageFile(t, asGIF, 1000, 600), 36 * 22},
		"lossy WebP":             {"RIFF\xda\x04\x00\x00WEBPVP8 \xce\x04\x00\x00\x10\x85\x00\x9d\x01\x2a\xe8\x03\x58\x02\x3e\x91", 36 * 22},
		"lossless WebP":          {"RIFF\x3c\x00\x00\x00WEBPVP8L\x2f\x00\x00\x00\x2f\xe7\xc3\x95\x00\x07\x10\xf5\x8f\xfe\x07", 36 * 22},
		"WebP with transparency": {"RIFF\x1e\x05\x00\x00WEBPVP8X\x0a\x00\x00\x00\x10\x00\x00\x00\xe7\x03\x00\x57\x02\x00ALPH", 36 * 22},
		"a small lossless WebP":  {"RIFF\x11\x00\x00\x00WEBPVP8L\x05\x00\x00\x00\x2f\x00\x00\x00\x00", 1},
		"WebP of another form":   {"RIFF\x1e\x05\x00\x00WEBPVP9 " + strings.Repeat("\x01", 20), 0},
		"a cut-off WebP":         {"RIFF\x1e\x05\x00\x00WEBPVP8X\x0a", 0},
		"a cut-off PNG":          {pngBytes, 0},
		"a cut-off JPEG":         {photo[:20], 0},
		"HEIC":                   {heicBytes, 0},
		"SVG":                    {"<svg width=\"1000\" height=\"600\"/>", 0},
		"no image":               {"hello", 0},
		"nothing":                {"", 0},
	} {
		if got := imageSquares(encoded(test.file)); got != test.want {
			t.Errorf("%s covers %d squares, want %d", name, got, test.want)
		}
	}
}

// Every part that holds an inline image says its size, whatever type it declares, and a URL or an ID says none.
func TestEachPartWithAnImageIsMeasured(t *testing.T) {
	file := "data:image/png;base64," + encoded(imageFile(t, png.Encode, 1000, 600))
	mislabeled := strings.Replace(file, "png", "jpg", 1)
	for name, test := range map[string]struct {
		responses     bool
		field, value  string
		images        []int
		unmeasured    int
		measuredWhole bool
	}{
		"two images": {field: "messages", value: `[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + file + `"}},{"type":"image_url","image_url":{"url":"` + mislabeled + `"}}]}]`,
			images: []int{792, 792}, measuredWhole: true},
		"a file": {field: "messages", value: `[{"role":"user","content":[{"type":"file","file":{"filename":"a.png","file_data":"` + file + `"}}]}]`,
			images: []int{792}, measuredWhole: true},
		"a URL": {field: "messages", value: `[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + file + `"}},{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]`,
			images: []int{792, 0}},
		"an ID": {responses: true, field: "input", value: `[{"role":"user","content":[{"type":"input_image","file_id":"file-1"}]}]`, images: []int{0}},
		"a screenshot": {responses: true, field: "input", value: `[{"type":"computer_call_output","call_id":"a","output":{"type":"computer_screenshot","image_url":"` + file + `"}}]`,
			images: []int{792}, measuredWhole: true},
		"a function's result": {responses: true, field: "input", value: `[{"type":"function_call_output","call_id":"a","output":[{"type":"input_image","image_url":"` + file + `"}]}]`,
			images: []int{792}, measuredWhole: true},
		"a video's frame": {responses: true, field: "input", value: `[{"type":"video_read_call_output","call_id":"a","output":{"frames":[{"timestamp_seconds":0,"image_url":"` + file + `"}]}}]`,
			images: []int{792}, measuredWhole: true},
		"a mask": {responses: true, field: "tools", value: `[{"type":"image_generation","input_image_mask":{"image_url":"` + file + `"}}]`,
			images: []int{792}, measuredWhole: true},
		"an image and a document": {responses: true, field: "input", value: `[{"role":"user","content":[{"type":"input_image","image_url":"` + file + `"},{"type":"input_file","file_url":"https://example.com/a.pdf"}]}]`,
			images: []int{792}, unmeasured: 1},
		"text": {field: "messages", value: `[{"role":"user","content":"hi"}]`, measuredWhole: true},
	} {
		stats, err := Process(map[string]json.RawMessage{test.field: json.RawMessage(test.value)}, test.responses, Options{})
		if err != nil || !reflect.DeepEqual(stats.Images, test.images) || stats.Unmeasured != test.unmeasured || stats.Measured() != test.measuredWhole {
			t.Errorf("%s: %v, %+v", name, err, stats)
		}
	}
}
