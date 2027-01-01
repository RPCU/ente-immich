package library

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/entecrypto"
	"github.com/RPCU/ente-immich/internal/fakemuseum"
)

func ptr[T any](v T) *T { return &v }

type fixture struct {
	m   *fakemuseum.Museum
	ana *fakemuseum.Account
	lib *Library
	reg *Registry
	// secrets are the ones the library got (wiped on drop).
	secrets ente.Secrets
	clock   time.Time
	ids     map[string]int64
}

func day(d int) time.Time { return time.Date(2024, 5, d, 12, 0, 0, 0, time.UTC) }

// setup: ana's camera roll, an archived album, a hidden collection, her
// favorites, and an album bo shares with her.
func setup(t *testing.T) *fixture {
	t.Helper()
	m := fakemuseum.New()
	t.Cleanup(m.Close)
	f := &fixture{m: m, ana: m.AddAccount("ana@example.com", "pw"), ids: map[string]int64{}, clock: day(20)}
	bo := m.AddAccount("bo@example.com", "pw")
	camera := m.AddCollection(f.ana, "Camera", fakemuseum.CollectionOptions{})
	archived := m.AddCollection(f.ana, "Old", fakemuseum.CollectionOptions{Archived: true})
	hidden := m.AddCollection(f.ana, ".hidden", fakemuseum.CollectionOptions{Hidden: true})
	favorites := m.AddCollection(f.ana, "Favorites", fakemuseum.CollectionOptions{Type: ente.TypeFavorites})
	trip := m.AddCollection(bo, "Trip", fakemuseum.CollectionOptions{})
	m.Share(trip, f.ana)
	f.ids["a"] = m.AddFile(camera, fakemuseum.FileSpec{Name: "a.jpg", Taken: day(1), Lat: ptr(48.8), Lng: ptr(2.3)})
	f.ids["b"] = m.AddFile(camera, fakemuseum.FileSpec{Name: "b.mov", Taken: day(3), Video: true})
	f.ids["c"] = m.AddFile(archived, fakemuseum.FileSpec{Name: "c.jpg", Taken: day(2)})
	f.ids["h"] = m.AddFile(hidden, fakemuseum.FileSpec{Name: "h.jpg", Taken: day(4)})
	f.ids["x"] = m.AddFile(camera, fakemuseum.FileSpec{Name: "x.jpg", Taken: day(5), Private: map[string]any{"visibility": 1}})
	f.ids["bo"] = m.AddFile(trip, fakemuseum.FileSpec{Name: "bo.jpg", Taken: day(6)})
	m.AddTo(favorites, f.ids["a"])
	m.AddTo(archived, f.ids["a"]) // in Camera too: not archived, listed once
	c := m.Client()
	s, _, err := c.Login(context.Background(), "ana@example.com", "pw")
	if err != nil {
		t.Fatal(err)
	}
	f.reg = NewRegistry(c)
	f.reg.now = func() time.Time { return f.clock }
	f.secrets = s
	f.lib = f.reg.Put("sub-ana", []byte("hash-1"), s, "")
	if err := f.lib.Fresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.reg.Release("sub-ana", f.lib)
	return f
}

func names(items []Item) string {
	var out []string
	for _, it := range items {
		out = append(out, it.Name)
	}
	return strings.Join(out, ",")
}

func TestSearch(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct {
		name string
		q    Query
		want string
	}{
		{"own timeline, deduplicated, no hidden, no shared", Query{}, "a.jpg,c.jpg,b.mov,x.jpg"},
		{"newest first", Query{Desc: true}, "x.jpg,b.mov,c.jpg,a.jpg"},
		{"not archived", Query{Archived: ptr(false)}, "a.jpg,b.mov"},
		{"archived (file or all its albums)", Query{Archived: ptr(true)}, "c.jpg,x.jpg"},
		{"date range, both ends included", Query{After: day(2), Before: day(3)}, "c.jpg,b.mov"},
		{"favorites", Query{Favorite: ptr(true)}, "a.jpg"},
		{"videos", Query{Video: ptr(true)}, "b.mov"},
		{"images", Query{Video: ptr(false), Archived: ptr(false)}, "a.jpg"},
		{"file name", Query{Name: "X.J"}, "x.jpg"},
		{"one id", Query{ID: f.ids["b"]}, "b.mov"},
		{"located", Query{Located: true}, "a.jpg"},
		{"hidden id", Query{ID: f.ids["h"]}, ""},
	} {
		if got := names(f.lib.Search(tc.q)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestAlbums(t *testing.T) {
	f := setup(t)
	own := f.lib.Albums(false)
	var got []string
	for _, a := range own {
		got = append(got, a.Name)
	}
	if strings.Join(got, ",") != "Old,Camera" {
		t.Errorf("own albums (no favorites, no hidden, newest change first): %v", got)
	}
	shared := f.lib.Albums(true)
	if len(shared) != 1 || shared[0].Name != "Trip" || !shared[0].Shared || shared[0].Count != 1 || shared[0].Cover != f.ids["bo"] {
		t.Fatalf("shared: %+v", shared)
	}
	info, items, err := f.lib.Album(shared[0].ID)
	if err != nil || info.Name != "Trip" || names(items) != "bo.jpg" {
		t.Errorf("album: %v %v %v", info.Name, names(items), err)
	}
	if got := names(f.lib.Search(Query{AlbumIDs: []int64{shared[0].ID}})); got != "bo.jpg" {
		t.Errorf("search in a shared album: %q", got)
	}
	// The hidden collection is not an album, and its id finds nothing.
	for _, a := range f.lib.albums {
		if a.Hidden {
			if _, _, err := f.lib.Album(a.ID); !errors.Is(err, ErrNotFound) {
				t.Error("the hidden collection is readable as an album")
			}
			if got := names(f.lib.Search(Query{AlbumIDs: []int64{a.ID}})); got != "" {
				t.Errorf("search in the hidden collection: %q", got)
			}
		}
	}
	if st := f.lib.Stats(); st.Photos != 4 || st.LastSync.IsZero() {
		t.Errorf("stats: %+v", st)
	}
}

func TestPhotoOnlyFromTheOwnList(t *testing.T) {
	f := setup(t)
	if _, err := f.lib.Photo(f.ids["bo"]); err != nil {
		t.Errorf("a photo of a shared album: %v", err)
	}
	if _, err := f.lib.Photo(f.ids["h"]); !errors.Is(err, ErrNotFound) {
		t.Error("a hidden photo is readable")
	}
	other := f.m.AddAccount("cy@example.com", "pw")
	col := f.m.AddCollection(other, "Private", fakemuseum.CollectionOptions{})
	id := f.m.AddFile(col, fakemuseum.FileSpec{Name: "cy.jpg"})
	f.clock = f.clock.Add(MaxAge)
	if err := f.lib.Fresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lib.Photo(id); !errors.Is(err, ErrNotFound) {
		t.Error("someone else's photo is readable")
	}
	if _, err := f.lib.Thumbnail(context.Background(), id); !errors.Is(err, ErrNotFound) {
		t.Error("someone else's thumbnail is readable")
	}
	if _, err := f.lib.Open(context.Background(), id); !errors.Is(err, ErrNotFound) {
		t.Error("someone else's original is readable")
	}
}

func TestIncrementalSync(t *testing.T) {
	f := setup(t)
	// A new photo shows after MaxAge, not before.
	newID := f.m.AddFile(f.collection(t, "Camera"), fakemuseum.FileSpec{Name: "new.jpg", Taken: day(10)})
	f.clock = f.clock.Add(time.Minute)
	_ = f.lib.Fresh(context.Background())
	if _, err := f.lib.Photo(newID); err == nil {
		t.Error("synced before MaxAge")
	}
	f.clock = f.clock.Add(MaxAge)
	if err := f.lib.Fresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lib.Photo(newID); err != nil {
		t.Error("new photo missing after sync")
	}
	// A removed photo goes.
	f.m.Remove(f.collection(t, "Camera"), f.ids["b"])
	f.clock = f.clock.Add(MaxAge)
	if err := f.lib.Fresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lib.Photo(f.ids["b"]); !errors.Is(err, ErrNotFound) {
		t.Error("removed photo still listed")
	}
}

// collection finds a fake collection by name through the museum's view.
func (f *fixture) collection(t *testing.T, name string) *fakemuseum.Collection {
	t.Helper()
	c := f.m.Collection(name)
	if c == nil {
		t.Fatalf("no collection %q", name)
	}
	return c
}

func TestThumbnail(t *testing.T) {
	f := setup(t)
	img, err := f.lib.Thumbnail(context.Background(), f.ids["a"])
	if err != nil || string(img) != "jpeg-a.jpg" {
		t.Fatalf("%q %v", img, err)
	}
}

func TestOpenSeeksByChunk(t *testing.T) {
	f := setup(t)
	content := make([]byte, 2*entecrypto.PlainChunkSize+5000)
	_, _ = rand.Read(content)
	id := f.m.AddFile(f.collection(t, "Camera"), fakemuseum.FileSpec{Name: "big.mov", Video: true, Content: content})
	f.clock = f.clock.Add(MaxAge)
	if err := f.lib.Fresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	file, err := f.lib.Open(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if file.Size() != int64(len(content)) {
		t.Fatalf("size %d", file.Size())
	}
	// Start in the third chunk: two 16-byte MAC reads, then the chunk.
	offset := int64(2*entecrypto.PlainChunkSize + 100)
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	before := len(f.m.StorageCalls())
	got := make([]byte, 50)
	if _, err := io.ReadFull(file, got); err != nil || !bytes.Equal(got, content[offset:offset+50]) {
		t.Fatalf("read at %d: %v", offset, err)
	}
	calls := f.m.StorageCalls()[before:]
	if len(calls) != 3 || !strings.HasSuffix(calls[0], "-"+itoa(entecrypto.CipherChunkSize-1)) {
		t.Errorf("storage calls: %v", calls)
	}
	// The MACs are remembered: seeking again needs one request.
	if _, err := file.Seek(offset+10, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	before = len(f.m.StorageCalls())
	if _, err := io.ReadFull(file, got); err != nil || !bytes.Equal(got, content[offset+10:offset+60]) {
		t.Fatal(err)
	}
	if n := len(f.m.StorageCalls()) - before; n != 1 {
		t.Errorf("%d storage calls after the MACs were known", n)
	}
	// Reading everything from the start works too.
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	all, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(all, content) {
		t.Fatalf("read all: %d bytes, %v", len(all), err)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestLiveImage(t *testing.T) {
	f := setup(t)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, body := range map[string]string{"image.heic": "still", "video.mov": "motion"} {
		w, _ := z.Create(name)
		_, _ = w.Write([]byte(body))
	}
	_ = z.Close()
	id := f.m.AddFile(f.collection(t, "Camera"), fakemuseum.FileSpec{Name: "live.heic", Live: true, Content: buf.Bytes()})
	f.clock = f.clock.Add(MaxAge)
	if err := f.lib.Fresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	img, ext, err := f.lib.LiveImage(context.Background(), id)
	if err != nil || string(img) != "still" || ext != ".heic" {
		t.Fatalf("%q %q %v", img, ext, err)
	}
	if _, _, err := f.lib.LiveImage(context.Background(), f.ids["a"]); !errors.Is(err, ErrNotLive) {
		t.Errorf("not live: %v", err)
	}
}

func (f *fixture) addLive(t *testing.T, entries map[string][]byte) int64 {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, body := range entries {
		w, _ := z.Create(name)
		_, _ = w.Write(body)
	}
	_ = z.Close()
	id := f.m.AddFile(f.collection(t, "Camera"), fakemuseum.FileSpec{Name: "live.heic", Live: true, Content: buf.Bytes()})
	f.clock = f.clock.Add(MaxAge)
	if err := f.lib.Fresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestLiveImageLimits(t *testing.T) {
	f := setup(t)
	many := map[string][]byte{"image.heic": []byte("still")}
	for i := 0; i < maxLiveEntries; i++ {
		many["video"+strconv.Itoa(i)+".mov"] = nil
	}
	if _, _, err := f.lib.LiveImage(context.Background(), f.addLive(t, many)); !errors.Is(err, errLiveTooManyEntries) {
		t.Errorf("%d entries: %v", len(many), err)
	}
	old := maxLivePhoto
	maxLivePhoto = 1 << 10
	t.Cleanup(func() { maxLivePhoto = old })
	// A small zip whose image expands past the limit.
	big := map[string][]byte{"image.heic": bytes.Repeat([]byte{0}, 4<<10), "video.mov": []byte("m")}
	if _, _, err := f.lib.LiveImage(context.Background(), f.addLive(t, big)); !errors.Is(err, errLiveTooLarge) {
		t.Errorf("expanding image: %v", err)
	}
	rnd := make([]byte, 4<<10)
	_, _ = rand.Read(rnd)
	if _, _, err := f.lib.LiveImage(
		context.Background(),
		f.addLive(t, map[string][]byte{"image.heic": rnd, "video.mov": nil}),
	); !errors.Is(
		err,
		errLiveTooLarge,
	) {
		t.Errorf("large zip: %v", err)
	}
}

func TestBadMACsAreForgotten(t *testing.T) {
	f := setup(t)
	content := make([]byte, entecrypto.PlainChunkSize+100)
	_, _ = rand.Read(content)
	id := f.m.AddFile(f.collection(t, "Camera"), fakemuseum.FileSpec{Name: "v.mov", Video: true, Content: content})
	f.clock = f.clock.Add(MaxAge)
	if err := f.lib.Fresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.lib.macs.put(id, 0, make([]byte, entecrypto.MACSize)) // a wrong MAC
	file, err := f.lib.Open(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	_, _ = file.Seek(entecrypto.PlainChunkSize, io.SeekStart)
	if _, err := io.ReadAll(file); err == nil {
		t.Fatal("decrypted with a wrong MAC")
	}
	if len(f.lib.macs.get(id, 1)) != 0 {
		t.Error("the wrong MAC is still cached")
	}
	_, _ = file.Seek(entecrypto.PlainChunkSize+1, io.SeekStart)
	got, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(got, content[entecrypto.PlainChunkSize+1:]) {
		t.Errorf("after forgetting: %v", err)
	}
	if file.SeekCost(entecrypto.PlainChunkSize) != 0 || file.SeekCost(int64(MaxMACFetches+5)*entecrypto.PlainChunkSize) <= MaxMACFetches {
		t.Error("seek cost")
	}
}

// The registry keeps a library while its key is used, and drops it (keys
// wiped, nothing refreshed) after an hour without requests.
func TestRegistryDropsIdleLibraries(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	unlocks := 0
	unlock := func() (ente.Secrets, string, error) {
		unlocks++
		return ente.Secrets{}, "", errors.New("not expected")
	}
	use := func() {
		t.Helper()
		l, err := f.reg.Get("sub-ana", []byte("hash-1"), unlock)
		if err != nil || l != f.lib || unlocks != 0 {
			t.Fatalf("cached library not reused: %v %d", err, unlocks)
		}
		f.reg.Release("sub-ana", l)
	}
	use()
	f.clock = f.clock.Add(IdleTTL - time.Minute)
	if f.reg.Sweep() != 0 || f.reg.Peek("sub-ana") == nil {
		t.Fatal("dropped while in use")
	}
	use() // a request: the hour starts again
	f.clock = f.clock.Add(IdleTTL - time.Minute)
	if f.reg.Sweep() != 0 {
		t.Fatal("dropped although used")
	}
	calls := len(f.m.Calls())
	f.clock = f.clock.Add(2 * time.Minute)
	if f.reg.Sweep() != 1 || f.reg.Peek("sub-ana") != nil {
		t.Fatal("not dropped after an idle hour")
	}
	if !bytes.Equal(f.secrets.MasterKey, make([]byte, len(f.secrets.MasterKey))) || !bytes.Equal(f.secrets.Token, make([]byte, len(f.secrets.Token))) {
		t.Error("keys not wiped")
	}
	if len(f.lib.Search(Query{})) != 0 {
		t.Error("the list stayed in memory")
	}
	if err := f.lib.Fresh(ctx); !errors.Is(err, ErrWiped) {
		t.Errorf("a dropped library synced: %v", err)
	}
	// Nothing runs for a dropped library, however long.
	f.clock = f.clock.Add(24 * time.Hour)
	f.reg.Sweep()
	if len(f.m.Calls()) != calls {
		t.Errorf("museum called after the drop: %v", f.m.Calls()[calls:])
	}
	// The next request opens the secrets again.
	if _, err := f.reg.Get("sub-ana", []byte("hash-1"), unlock); err == nil || unlocks != 1 {
		t.Errorf("not unlocked again: %v %d", err, unlocks)
	}
}

// A library in use (a long upload or video) is never swept, and its keys
// are wiped only when the last use ends, however it was dropped.
func TestRegistryKeepsLibrariesInUse(t *testing.T) {
	f := setup(t)
	l := f.reg.Use("sub-ana")
	f.clock = f.clock.Add(3 * IdleTTL)
	if f.reg.Sweep() != 0 || f.reg.Peek("sub-ana") == nil {
		t.Fatal("swept while in use")
	}
	f.reg.Release("sub-ana", l) // the hour starts again at the end of the use
	if f.reg.Sweep() != 0 {
		t.Fatal("swept right after a long use")
	}
	l = f.reg.Use("sub-ana")
	f.reg.Forget("sub-ana") // Disconnect during a request
	if bytes.Equal(f.secrets.MasterKey, make([]byte, 32)) {
		t.Fatal("keys wiped under a running request")
	}
	if f.reg.Use("sub-ana") != nil {
		t.Error("a dropped library took a new request")
	}
	// Writes of a dropped library never reach museum.
	calls := len(f.m.Calls())
	if err := l.SetFavorite(context.Background(), []int64{f.ids["a"]}, true); !errors.Is(err, ErrWiped) {
		t.Errorf("write after drop: %v", err)
	}
	if _, _, err := l.CreateAlbum(context.Background(), "x", "", nil); !errors.Is(err, ErrWiped) {
		t.Errorf("album after drop: %v", err)
	}
	if len(f.m.Calls()) != calls {
		t.Errorf("museum called: %v", f.m.Calls()[calls:])
	}
	f.reg.Release("sub-ana", l)
	if !bytes.Equal(f.secrets.MasterKey, make([]byte, 32)) || !l.Dropped() {
		t.Error("keys not wiped after the last use")
	}
}

// Disconnect or New key while a request opens the secrets: the opened copy
// is wiped, never cached.
func TestRegistryStaleUnlock(t *testing.T) {
	for name, change := range map[string]func(r *Registry){
		"disconnect": func(r *Registry) { r.Forget("sub-ana") },
		"new key": func(r *Registry) {
			r.Release("sub-ana", r.Put("sub-ana", []byte("hash-2"), ente.Secrets{UserID: 1, Token: []byte("t2"), MasterKey: bytes.Repeat([]byte{3}, 32)}, ""))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			f.reg.Forget("sub-ana")
			opened := ente.Secrets{UserID: 1, Token: []byte("t1"), MasterKey: bytes.Repeat([]byte{5}, 32)}
			_, err := f.reg.Get("sub-ana", []byte("hash-1"), func() (ente.Secrets, string, error) {
				change(f.reg) // happens while the row is being opened
				return opened, "", nil
			})
			if !errors.Is(err, ErrStale) {
				t.Fatalf("err %v", err)
			}
			if !bytes.Equal(opened.MasterKey, make([]byte, 32)) || !bytes.Equal(opened.Token, make([]byte, 2)) {
				t.Error("opened secrets not wiped")
			}
			if l := f.reg.Peek("sub-ana"); name == "disconnect" && l != nil {
				t.Error("a disconnected link was cached again")
			} else if name == "new key" && (l == nil || l.Dropped() || l.Secrets().Token[0] != 't') {
				t.Error("the new key's library was replaced or wiped")
			}
		})
	}
	// Two first requests of the same key at once: both get the library.
	f := setup(t)
	f.reg.Forget("sub-ana")
	var first *Library
	second, err := f.reg.Get("sub-ana", []byte("hash-1"), func() (ente.Secrets, string, error) {
		first, _ = f.reg.Get("sub-ana", []byte("hash-1"), func() (ente.Secrets, string, error) {
			return ente.Secrets{Token: []byte("a"), MasterKey: make([]byte, 32)}, "", nil
		})
		return ente.Secrets{Token: []byte("b"), MasterKey: make([]byte, 32)}, "", nil
	})
	if err != nil || first == nil || second != first {
		t.Errorf("concurrent first requests: %v", err)
	}
}

func TestRegistryForgetAndNewKey(t *testing.T) {
	f := setup(t)
	s2 := ente.Secrets{UserID: f.secrets.UserID, Token: []byte("t2"), MasterKey: bytes.Repeat([]byte{3}, 32)}
	l2, err := f.reg.Get("sub-ana", []byte("hash-2"), func() (ente.Secrets, string, error) { return s2, "", nil })
	if err != nil || l2 == f.lib {
		t.Fatal("a new key reused the old library")
	}
	if !bytes.Equal(f.secrets.MasterKey, make([]byte, 32)) {
		t.Error("old library's keys not wiped")
	}
	f.reg.Release("sub-ana", l2)
	f.reg.Forget("sub-ana")
	if f.reg.Peek("sub-ana") != nil || !bytes.Equal(s2.MasterKey, make([]byte, 32)) {
		t.Error("forget kept the library or its keys")
	}
}

func TestRegistryForgetKeyKeepsANewerKey(t *testing.T) {
	f := setup(t)
	f.reg.ForgetKey("sub-ana", []byte("hash-old"))
	if f.reg.Peek("sub-ana") == nil {
		t.Error("an old key's failure dropped the current library")
	}
	f.reg.ForgetKey("sub-ana", []byte("hash-1"))
	if f.reg.Peek("sub-ana") != nil {
		t.Error("not dropped")
	}
}
