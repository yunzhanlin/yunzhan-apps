package verification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"local/panel/internal/appcatalog"
)

func readPublishedFile(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("../..", name))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func readPublishedBundle(t *testing.T, name string) (catalog, signature string) {
	t.Helper()
	var bundle struct {
		Catalog   string `json:"catalog"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(readPublishedFile(t, name), &bundle); err != nil {
		t.Fatal(err)
	}
	return bundle.Catalog, bundle.Signature
}

func TestStableIDSRuleDataRefreshVerifiesCurrentSignaturesAndReviewedRules(t *testing.T) {
	const prefix = "dist/apps/network-threat-detection/rule-data/et-open-web-bsd-v1/"
	data, dataSignature := readPublishedBundle(t, prefix+"catalog-v1.bundle.json")
	// The frozen 1.3.1 consumer has its own signed application identity.
	// The native published-source job also runs this test with the current catalogue.
	client, original, historicalTime := publishedEnvelope(t)
	app, appSignature := string(original.AppCatalog), string(original.AppSignature)
	if os.Getenv("YZ_VERIFY_CURRENT_IDS") == "1" {
		app, appSignature = readPublishedBundle(t, "signatures/catalog-v1.bundle.json")
	}
	var meta struct {
		Sequence    uint64 `json:"sequence"`
		PublishedAt string `json:"published_at"`
		Feed        struct {
			ID          string `json:"id"`
			ManifestSHA string `json:"manifest_sha256"`
		} `json:"feed"`
	}
	if err := json.Unmarshal([]byte(data), &meta); err != nil {
		t.Fatal(err)
	}
	manifestSHA := meta.Feed.ManifestSHA
	digest, digestErr := hex.DecodeString(manifestSHA)
	if meta.Sequence < 5 || digestErr != nil || len(digest) != sha256.Size {
		t.Fatal("invalid refreshed data identity")
	}
	if filepath.Base(meta.Feed.ID) != meta.Feed.ID || meta.Feed.ID == "." || meta.Feed.ID == ".." || meta.Feed.ID == "" {
		t.Fatal("invalid refreshed feed ID")
	}
	var appCatalog appcatalog.Catalog
	if err := json.Unmarshal([]byte(app), &appCatalog); err != nil {
		t.Fatal(err)
	}
	var application appcatalog.CatalogItem
	for _, item := range appCatalog.Apps {
		if item.ID == "network-threat-detection" {
			application = item
			break
		}
	}
	if application.Version == "" || filepath.Base(application.Version) != application.Version || application.Version == "." || application.Version == ".." {
		t.Fatal("current IDS app not found")
	}
	publication, err := time.Parse(time.RFC3339, meta.PublishedAt)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, name := range []string{"manifest.json", "LICENSE", "BSD-License.txt", "classification.config", "reference.config", "et-open.rules"} {
		files[name] = readPublishedFile(t, prefix+"feeds/"+meta.Feed.ID+"/"+manifestSHA+"/"+name)
	}
	envelope := appcatalog.RuleDataEnvelope{
		AppCatalog: []byte(app), AppSignature: []byte(appSignature),
		AppManifest: readPublishedFile(t, "dist/apps/network-threat-detection/"+application.Version+"/manifest.json"),
		DataCatalog: []byte(data), DataSignature: []byte(dataSignature), Files: files,
	}
	ctx := context.Background()
	prior, _, err := client.VerifyRuleDataEnvelope(ctx, original, "1.3.1", appSHA,
		"et-open-web-20261021", ruleSHA, historicalTime, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Recheck the previous publication at its original clock, then use it
	// only as an anti-rollback cursor for the next signed generation.
	oldData, oldSignature := readPublishedBundle(t, prefix+"history/sequence-5/catalog-v1.bundle.json")
	oldTime := time.Date(2026, 12, 1, 7, 9, 19, 0, time.UTC)
	const oldSHA = "927948e1fd40b380236fb48aac80d8873fefa665e2f2bca93fe2785a6ebf5f18"
	old := envelope
	old.DataCatalog, old.DataSignature = []byte(oldData), []byte(oldSignature)
	old.Files = map[string][]byte{}
	for name := range files {
		old.Files[name] = readPublishedFile(t, prefix+"feeds/et-open-web-20261201/"+oldSHA+"/"+name)
	}
	last, previous, err := client.VerifyRuleDataEnvelope(ctx, old, application.Version, application.SHA256, "et-open-web-20261201", oldSHA, oldTime, &prior)
	if err != nil || last.Catalog().Sequence != 5 || len(previous.Rules) != 1517 {
		t.Fatal("invalid sequence 5 history", err)
	}
	proof, bundle, err := client.VerifyRuleDataEnvelope(ctx, envelope, application.Version, application.SHA256,
		meta.Feed.ID, manifestSHA, publication.Add(time.Second), &last)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Catalog().Sequence != meta.Sequence || len(bundle.Rules) == 0 || len(bundle.Rules) != bundle.Manifest.EnabledRuleCount {
		t.Fatal("unexpected signed refresh counts")
	}
	if meta.Sequence == 6 && (manifestSHA != "f0647219476d823f70519c7c06be8de8c97978c97ba8efcdd41f6bcf44322446" || len(bundle.Rules) != 1527) {
		t.Fatal("unexpected sequence 6 manifest or count")
	}
	if meta.Sequence <= 5 {
		t.Fatal("rule feed did not advance")
	}
	if _, _, err := client.VerifyRuleDataEnvelope(ctx, old, application.Version, application.SHA256, "et-open-web-20261201", oldSHA, oldTime, &proof); err == nil {
		t.Fatal("accepted rollback to sequence 5")
	}
	damaged := envelope
	damaged.Files = make(map[string][]byte)
	for name, raw := range files {
		damaged.Files[name] = raw
	}
	damaged.Files["et-open.rules"] = append([]byte(nil), files["et-open.rules"]...)
	damaged.Files["et-open.rules"][0] ^= 1
	if _, _, err := client.VerifyRuleDataEnvelope(ctx, damaged, application.Version, application.SHA256, meta.Feed.ID, manifestSHA, publication.Add(time.Second), &last); err == nil {
		t.Fatal("accepted modified rule data")
	}
	if _, _, err := client.VerifyRuleDataEnvelope(ctx, envelope, application.Version, application.SHA256,
		meta.Feed.ID, manifestSHA, publication.Add(72*time.Hour), &proof); err == nil {
		t.Fatal("refresh ignores the signed validity window")
	}
}
