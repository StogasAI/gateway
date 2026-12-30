package inputfiles

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func playingSeconds(data []byte, rawRate int, chunk int) (int, bool) {
	length := audioLength{rawRate: rawRate}
	for len(data) > 0 {
		n := min(chunk, len(data))
		_, _ = length.Write(data[:n])
		data = data[n:]
	}
	return length.seconds()
}

func wavFile(codec, channels uint16, rate uint32, bits uint16, extensible bool, samples int) []byte {
	format := make([]byte, 16)
	binary.LittleEndian.PutUint16(format, codec)
	binary.LittleEndian.PutUint16(format[2:], channels)
	binary.LittleEndian.PutUint32(format[4:], rate)
	binary.LittleEndian.PutUint16(format[14:], bits)
	if extensible {
		binary.LittleEndian.PutUint16(format, 0xfffe)
		extension := make([]byte, 24)
		binary.LittleEndian.PutUint16(extension, 22)
		binary.LittleEndian.PutUint16(extension[8:], codec)
		format = append(format, extension...)
	}
	file := []byte("RIFF\x00\x00\x00\x00WAVE")
	// An odd chunk before the format takes a pad byte.
	file = append(file, "LIST\x03\x00\x00\x00abc\x00"...)
	file = append(file, "fmt "...)
	file = binary.LittleEndian.AppendUint32(file, uint32(len(format)))
	file = append(file, format...)
	file = append(file, "data"...)
	file = binary.LittleEndian.AppendUint32(file, uint32(samples))
	return append(file, make([]byte, samples)...)
}

// mp3Frames is a file of frames with the header, each as long as the header states.
func mp3Frames(header uint32, count int) []byte {
	frame, ok := parseMP3Frame(binary.BigEndian.AppendUint32(nil, header))
	if !ok {
		panic("no frame header")
	}
	var file []byte
	for range count {
		file = binary.BigEndian.AppendUint32(file, header)
		file = append(file, make([]byte, frame.bytes-4)...)
	}
	return file
}

// The lengths of the recorded files are ffprobe's. Each figure may run a few seconds above the
// length, for the tags, and never below it.
func TestAudioLengthCoversWhatADecoderPlays(t *testing.T) {
	const (
		layer3 = 0xfffb9000 // MPEG-1 Layer III, 128 kbit/s, 44,100 Hz: 417 bytes and 1,152 samples.
		low    = 0xffe31800 // MPEG-2.5 Layer III, 8 kbit/s, 8,000 Hz: 72 bytes and 576 samples.
	)
	read := func(name string) []byte {
		data, err := os.ReadFile("testdata/audio/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	id3 := func(size int) []byte {
		return append([]byte{'I', 'D', '3', 4, 0, 0, byte(size >> 21 & 0x7f), byte(size >> 14 & 0x7f), byte(size >> 7 & 0x7f), byte(size & 0x7f)}, make([]byte, size)...)
	}
	for _, test := range []struct {
		name     string
		data     []byte
		rawRate  int
		from, to int
	}{
		{name: "a recorded MP3 with both ID3 tags", data: read("tone.mp3"), from: 3, to: 8},
		{name: "a recorded MP3 of changing bit rates", data: read("tone-vbr.mp3"), from: 5, to: 8},
		{name: "a recorded mu-law WAV", data: read("mulaw.wav"), from: 2, to: 3},
		{name: "16-bit stereo WAV", data: wavFile(1, 2, 8000, 16, false, 64000), from: 2, to: 3},
		{name: "floating-point WAV in the extensible form", data: wavFile(3, 1, 16000, 32, true, 128000), from: 2, to: 3},
		// A decoder plays one sample a second if the file says so.
		{name: "a WAV that states one sample a second", data: wavFile(1, 1, 1, 8, false, 500), from: 500, to: 600},
		{name: "frames alone", data: mp3Frames(layer3, 100), from: 3, to: 3},
		{name: "the lowest bit rate", data: mp3Frames(low, 100), from: 8, to: 8},
		{name: "a last frame that the file cuts", data: mp3Frames(layer3, 100)[:99*417+10], from: 3, to: 3},
		{name: "a second tag before the frames", data: append(append(id3(20), id3(0)...), mp3Frames(layer3, 100)...), from: 3, to: 4},
		{name: "a tag after the frames", data: append(mp3Frames(layer3, 100), make([]byte, 128)...), from: 3, to: 5},
		{name: "raw samples", data: make([]byte, 48000), rawRate: 24000, from: 1, to: 2},
		// The request states raw samples, so a header inside them does not shorten them.
		{name: "raw samples that look like a WAV", data: wavFile(1, 2, 48000, 16, false, 96000), rawRate: 8000, from: 12, to: 13},
		{name: "another container", data: read("tone.ogg")},
		{name: "a WAV codec that packs samples", data: read("adpcm.wav")},
		{name: "a WAV whose samples come first", data: append([]byte("RIFF\x00\x00\x00\x00WAVEdata\x10\x00\x00\x00"), make([]byte, 64)...)},
		{name: "a WAV that states no sample rate", data: wavFile(1, 1, 0, 16, false, 64)},
		{name: "a file of another kind in a WAV's place", data: []byte("RIFF\x00\x00\x00\x00AVI LIST")},
		{name: "bytes before the first frame", data: append([]byte("junk"), mp3Frames(layer3, 100)...)},
		{name: "frames of two formats", data: append(mp3Frames(layer3, 100), mp3Frames(low, 100)...)},
		// A frame without a bit rate ends where the next begins, so its header gives no size.
		{name: "a first frame without a bit rate", data: append(binary.BigEndian.AppendUint32(nil, 0xfffb0000), make([]byte, 400)...)},
		{name: "frames without a bit rate after others", data: append(mp3Frames(layer3, 100), bytes.Repeat(append(binary.BigEndian.AppendUint32(nil, 0xffe30800), make([]byte, 9)...), 400)...)},
		{name: "a large tag before the frames", data: append(id3(5000), mp3Frames(layer3, 100)...)},
		{name: "much after the frames", data: append(mp3Frames(layer3, 100), make([]byte, 5000)...)},
		{name: "a tag alone", data: id3(100)},
		{name: "nothing"},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The bytes arrive in pieces of any size.
			for _, chunk := range []int{1, 7, 4096, 1 << 20} {
				seconds, ok := playingSeconds(test.data, test.rawRate, chunk)
				if ok != (test.to > 0) || seconds < test.from || seconds > test.to {
					t.Fatalf("pieces of %d bytes give %d seconds (%t), want %d to %d", chunk, seconds, ok, test.from, test.to)
				}
			}
		})
	}
}

// An audio part counts by its length where its bytes state it, a file part only where it declares
// audio, and every other audio part as audio of unknown length.
func TestProcessCountsAudioByItsLength(t *testing.T) {
	wav := base64.StdEncoding.EncodeToString(wavFile(1, 1, 8000, 16, false, 160000))
	ogg, err := os.ReadFile("testdata/audio/tone.ogg")
	if err != nil {
		t.Fatal(err)
	}
	process := func(t *testing.T, responses bool, parts string) Stats {
		t.Helper()
		body := `{"messages":[{"role":"user","content":[` + parts + `]}]}`
		if responses {
			body = `{"input":[{"role":"user","content":[` + parts + `]}]}`
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &fields); err != nil {
			t.Fatal(err)
		}
		stats, err := Process(fields, responses, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return stats
	}
	for _, test := range []struct {
		name      string
		responses bool
		parts     string
		want      Stats
	}{
		{
			name:  "Chat audio parts",
			parts: `{"type":"input_audio","input_audio":{"data":"` + wav + `","format":"wav"}},{"type":"input_audio","input_audio":{"data":"` + wav + `","format":"wav"}}`,
			want:  Stats{Count: 2, AudioSeconds: 22, Opaque: "messages[0].content[0]"},
		},
		{
			name:  "audio in a file part",
			parts: `{"type":"file","file":{"file_data":"data:audio/wav;base64,` + wav + `"}}`,
			want:  Stats{Count: 1, AudioSeconds: 11, Opaque: "messages[0].content[0]"},
		},
		{
			name:  "the same bytes in a file part of another type",
			parts: `{"type":"file","file":{"file_data":"data:application/pdf;base64,` + wav + `"}}`,
			want:  Stats{Count: 1, Unmeasured: 1, Opaque: "messages[0].content[0]"},
		},
		{
			name:  "audio whose bytes state no length",
			parts: `{"type":"input_audio","input_audio":{"data":"` + base64.StdEncoding.EncodeToString(ogg) + `","format":"ogg"}}`,
			want:  Stats{Count: 1, Unmeasured: 1, Opaque: "messages[0].content[0]"},
		},
		{
			name:      "a Responses audio part",
			responses: true,
			parts:     `{"type":"input_audio","audio_url":"data:audio/wav;base64,` + wav + `"}`,
			want:      Stats{Count: 1, AudioSeconds: 11, Opaque: "input[0].content[0]"},
		},
		{
			name:      "raw samples at a stated rate",
			responses: true,
			parts:     `{"type":"input_audio","audio_url":"data:audio/pcm;base64,` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 48000)) + `","format":{"type":"audio/pcm","sample_rate":24000}}`,
			want:      Stats{Count: 1, AudioSeconds: 2, Opaque: "input[0].content[0]"},
		},
		{
			name:      "a provider's audio file",
			responses: true,
			parts:     `{"type":"input_audio","file_id":"file-1"}`,
			want:      Stats{Count: 1, IDs: 1, Unmeasured: 1, Opaque: "input[0].content[0]", FileID: "input[0].content[0]"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			stats := process(t, test.responses, test.parts)
			stats.InlineBytes = 0
			if !reflect.DeepEqual(stats, test.want) {
				t.Fatalf("stats are %+v, want %+v", stats, test.want)
			}
		})
	}
}
