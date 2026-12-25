package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"io"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	capnp "capnproto.org/go/capnp/v3"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/rpc"
)

func TestMultiClientListAllItemsAndRefcountedDelete(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	eng := NewEngine(EngineConfig{
		DB:             db,
		BlobStoreDir:   filepath.Join(dir, "blobs"),
		SpoolDir:       filepath.Join(dir, "spool"),
		QueueDir:       filepath.Join(dir, "queue"),
		DataShards:     2,
		ParityShards:   1,
		ShardSize:      1024 * 1024,
		StandaloneMode: true,
	})
	defer eng.Wait()

	clientA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	clientB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, pk := range []string{clientA, clientB} {
		if _, err := db.Exec(`INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)`, pk); err != nil {
			t.Fatalf("seed client %s: %v", pk[:8], err)
		}
	}

	makeItem := func(payload string, special bool) rpc.ItemData {
		data := []byte(payload)
		h := hex.EncodeToString(crypto.Hash(data))
		return rpc.ItemData{
			Meta: rpc.Metadata{Hash: h, Size: int64(len(data)), IsSpecial: special},
			Data: data,
		}
	}

	blobOnlyA := makeItem("private-blob-A", false)
	blobOnlyB := makeItem("private-blob-B", false)
	blobShared := makeItem("shared-dedup-blob", false)
	specialA := makeItem("metadata-bundle-A", true)

	// Client A uploads blobOnlyA, blobShared, and specialA.
	for _, it := range []rpc.ItemData{blobOnlyA, blobShared, specialA} {
		if _, err := eng.OfferItems(ctx, clientA, []rpc.Metadata{it.Meta}); err != nil {
			t.Fatalf("OfferItems A: %v", err)
		}
		if err := eng.IngestItems(ctx, clientA, []rpc.ItemData{it}, false); err != nil {
			t.Fatalf("IngestItems A: %v", err)
		}
	}

	// Client B uploads blobOnlyB and offers blobShared (deduplicated!).
	if _, err := eng.OfferItems(ctx, clientB, []rpc.Metadata{blobOnlyB.Meta}); err != nil {
		t.Fatalf("OfferItems B private: %v", err)
	}
	if err := eng.IngestItems(ctx, clientB, []rpc.ItemData{blobOnlyB}, false); err != nil {
		t.Fatalf("IngestItems B private: %v", err)
	}
	planB, err := eng.OfferItems(ctx, clientB, []rpc.Metadata{blobShared.Meta})
	if err != nil {
		t.Fatalf("OfferItems B shared: %v", err)
	}
	if len(planB.NeededIndices) != 0 {
		t.Fatalf("expected blobShared to deduplicate for client B, got NeededIndices=%v", planB.NeededIndices)
	}

	// Re-offering by the same client (e.g. after `client reset`) must NOT inflate ref_count.
	if _, err := eng.OfferItems(ctx, clientA, []rpc.Metadata{blobOnlyA.Meta, blobShared.Meta}); err != nil {
		t.Fatalf("re-offer A: %v", err)
	}

	getBlobState := func(hash string) (refCount int, deleted bool) {
		var delAt sql.NullString
		if err := db.QueryRow(`SELECT ref_count, deleted_at FROM blobs WHERE hash = ?`, hash).Scan(&refCount, &delAt); err != nil {
			t.Fatalf("query blob %s: %v", hash, err)
		}
		return refCount, delAt.Valid
	}

	if rc, del := getBlobState(blobOnlyA.Meta.Hash); rc != 1 || del {
		t.Fatalf("expected blobOnlyA ref_count=1 deleted=false, got rc=%d del=%v", rc, del)
	}
	if rc, del := getBlobState(blobShared.Meta.Hash); rc != 2 || del {
		t.Fatalf("expected blobShared ref_count=2 deleted=false, got rc=%d del=%v", rc, del)
	}

	// 1. ListAllItems must isolate clients AND exclude special recovery blobs.
	listA, err := eng.ListAllItems(ctx, clientA)
	if err != nil {
		t.Fatalf("ListAllItems A: %v", err)
	}
	sort.Strings(listA)
	wantA := []string{blobOnlyA.Meta.Hash, blobShared.Meta.Hash}
	sort.Strings(wantA)
	if len(listA) != len(wantA) || listA[0] != wantA[0] || listA[1] != wantA[1] {
		t.Fatalf("ListAllItems(A) = %v, want %v (must exclude client B and special blobs)", listA, wantA)
	}

	listB, err := eng.ListAllItems(ctx, clientB)
	if err != nil {
		t.Fatalf("ListAllItems B: %v", err)
	}
	sort.Strings(listB)
	wantB := []string{blobOnlyB.Meta.Hash, blobShared.Meta.Hash}
	sort.Strings(wantB)
	if len(listB) != len(wantB) || listB[0] != wantB[0] || listB[1] != wantB[1] {
		t.Fatalf("ListAllItems(B) = %v, want %v", listB, wantB)
	}

	// 2. Client A attempting to delete Client B's private blob must be a no-op.
	if err := eng.DeleteItems(ctx, clientA, []string{blobOnlyB.Meta.Hash}); err != nil {
		t.Fatalf("DeleteItems A on B's blob: %v", err)
	}
	if rc, del := getBlobState(blobOnlyB.Meta.Hash); rc != 1 || del {
		t.Fatalf("client A must not be able to delete client B's blob: rc=%d del=%v", rc, del)
	}

	// 3. Client A deleting blobShared decrements ref_count from 2 -> 1 without marking deleted.
	if err := eng.DeleteItems(ctx, clientA, []string{blobShared.Meta.Hash}); err != nil {
		t.Fatalf("DeleteItems A on shared: %v", err)
	}
	if rc, del := getBlobState(blobShared.Meta.Hash); rc != 1 || del {
		t.Fatalf("expected blobShared to remain live for client B (rc=1, del=false), got rc=%d del=%v", rc, del)
	}
	// Client A no longer sees blobShared; Client B still does.
	listA, _ = eng.ListAllItems(ctx, clientA)
	if len(listA) != 1 || listA[0] != blobOnlyA.Meta.Hash {
		t.Fatalf("expected ListAllItems(A) to only contain blobOnlyA, got %v", listA)
	}
	listB, _ = eng.ListAllItems(ctx, clientB)
	if len(listB) != 2 {
		t.Fatalf("expected ListAllItems(B) to still contain 2 blobs, got %v", listB)
	}

	// 4. Client B deleting blobShared drops ref_count to 0 and sets deleted_at (ready for GC).
	if err := eng.DeleteItems(ctx, clientB, []string{blobShared.Meta.Hash}); err != nil {
		t.Fatalf("DeleteItems B on shared: %v", err)
	}
	if rc, del := getBlobState(blobShared.Meta.Hash); rc != 0 || !del {
		t.Fatalf("expected blobShared to be marked deleted (rc=0, del=true), got rc=%d del=%v", rc, del)
	}

	// 5. Re-offering a soft-deleted blob resurrects it cleanly.
	if _, err := eng.OfferItems(ctx, clientA, []rpc.Metadata{blobShared.Meta}); err != nil {
		t.Fatalf("resurrect offer A: %v", err)
	}
	if rc, del := getBlobState(blobShared.Meta.Hash); rc != 1 || del {
		t.Fatalf("expected resurrected blobShared to have rc=1, del=false, got rc=%d del=%v", rc, del)
	}

	// 6. GetItemsForClient prevents client B from reading client A's private or special blobs,
	//    while allowing client A to read its own and both to read shared blobs.
	foundB, missingB, err := eng.GetItemsForClient(ctx, clientB, []string{blobOnlyA.Meta.Hash, specialA.Meta.Hash, blobOnlyB.Meta.Hash})
	if err != nil {
		t.Fatalf("GetItemsForClient B: %v", err)
	}
	if len(foundB) != 1 || foundB[0].Meta.Hash != blobOnlyB.Meta.Hash || len(missingB) != 2 {
		t.Fatalf("expected client B to only read blobOnlyB (2 denied), got found=%d missing=%v", len(foundB), missingB)
	}

	// 7. ListSpecialItems isolates per-client special recovery bundles.
	specA, err := eng.ListSpecialItems(ctx, clientA)
	if err != nil {
		t.Fatalf("ListSpecialItems A: %v", err)
	}
	if len(specA) != 1 || specA[0].Hash != specialA.Meta.Hash {
		t.Fatalf("expected client A to see only specialA, got %+v", specA)
	}
	specB, err := eng.ListSpecialItems(ctx, clientB)
	if err != nil {
		t.Fatalf("ListSpecialItems B: %v", err)
	}
	if len(specB) != 0 {
		t.Fatalf("expected client B to see 0 special blobs, got %+v", specB)
	}

	// 8. Ransomware protection: even the owning client cannot delete special=1 recovery blobs via DeleteItems.
	if err := eng.DeleteItems(ctx, clientA, []string{specialA.Meta.Hash}); err != nil {
		t.Fatalf("DeleteItems A on specialA: %v", err)
	}
	if rc, del := getBlobState(specialA.Meta.Hash); rc != 1 || del {
		t.Fatalf("client must NOT be able to delete special=1 recovery blob: rc=%d del=%v", rc, del)
	}
	if eng.KeepMetadataMinutes != 60*24*30 {
		t.Fatalf("expected default KeepMetadataMinutes = 43200 (30 days), got %d", eng.KeepMetadataMinutes)
	}
}

func TestBlobOwnersSchemaUsesClientIDAndMigratesLegacyDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy.db")

	// 1. Seed a legacy SQLite DB using client_public_key TEXT in blob_owners.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	legacyDDL := `
		CREATE TABLE clients (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			public_key TEXT UNIQUE NOT NULL,
			status TEXT NOT NULL DEFAULT 'trusted'
		);
		CREATE TABLE blobs (
			hash TEXT PRIMARY KEY,
			size INTEGER NOT NULL,
			special BOOLEAN NOT NULL DEFAULT 0,
			ref_count INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			deleted_at DATETIME
		);
		CREATE TABLE blob_owners (
			blob_hash TEXT NOT NULL,
			client_public_key TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			deleted_at DATETIME,
			PRIMARY KEY (blob_hash, client_public_key)
		);
		CREATE INDEX idx_blob_owners_client ON blob_owners(client_public_key);
		INSERT INTO clients (id, public_key, status) VALUES (7, 'deadbeef-client-pk', 'trusted');
		INSERT INTO blobs (hash, size, special) VALUES ('h_client', 100, 0), ('h_sys', 200, 1), ('h_local', 50, 0);
		INSERT INTO blob_owners (blob_hash, client_public_key, deleted_at) VALUES
			('h_client', 'deadbeef-client-pk', NULL),
			('h_sys', 'system-self-backup', NULL),
			('h_local', 'insecure-local-client', '2026-01-01 00:00:00');
	`
	if _, err := rawDB.Exec(legacyDDL); err != nil {
		rawDB.Close()
		t.Fatalf("seed legacy db: %v", err)
	}
	rawDB.Close()

	// 2. InitDB must cleanly migrate blob_owners to integer client_id.
	db, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB on legacy db: %v", err)
	}
	defer db.Close()

	var hasOldCol, hasNewCol int
	_ = db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('blob_owners') WHERE name = 'client_public_key'").Scan(&hasOldCol)
	_ = db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('blob_owners') WHERE name = 'client_id'").Scan(&hasNewCol)
	if hasOldCol != 0 || hasNewCol != 1 {
		t.Fatalf("unexpected blob_owners columns: has client_public_key=%d, has client_id=%d", hasOldCol, hasNewCol)
	}

	checkOwner := func(hash string, wantID int64, wantDeleted bool) {
		t.Helper()
		var gotID int64
		var delAt sql.NullString
		if err := db.QueryRow("SELECT client_id, deleted_at FROM blob_owners WHERE blob_hash = ?", hash).Scan(&gotID, &delAt); err != nil {
			t.Fatalf("query migrated owner for %s: %v", hash, err)
		}
		if gotID != wantID || delAt.Valid != wantDeleted {
			t.Fatalf("migrated owner for %s = (client_id=%d, deleted=%v), want (%d, %v)", hash, gotID, delAt.Valid, wantID, wantDeleted)
		}
	}
	checkOwner("h_client", 7, false)
	checkOwner("h_sys", OwnerIDSystemSelfBackup, false)
	checkOwner("h_local", OwnerIDInsecureLocal, true)
}

func TestBugACapnpDownloadIsolationAndClientPeerRoleSeparation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "server.db")

	db, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	const (
		adminPK   = "3076301006072a8648ce3d020106052b8104002203620004admin0000000000000000001"
		clientAPK = "3076301006072a8648ce3d020106052b8104002203620004clienta00000000000000001"
		clientBPK = "3076301006072a8648ce3d020106052b8104002203620004clientb00000000000000001"
		peerBPK   = "3076301006072a8648ce3d020106052b8104002203620004peerb0000000000000000001"
	)

	eng := NewEngine(EngineConfig{
		DB:             db,
		SQLitePath:     dbPath,
		BlobStoreDir:   filepath.Join(dir, "blobs"),
		SpoolDir:       filepath.Join(dir, "spool"),
		QueueDir:       filepath.Join(dir, "queue"),
		DataShards:     2,
		ParityShards:   1,
		ShardSize:      64 * 1024,
		KeepLocalCopy:  true,
		StandaloneMode: true,
		MasterKey:      bytes.Repeat([]byte{0x33}, 32),
		AdminPublicKey: adminPK,
	})
	defer eng.Wait()

	for _, pk := range []string{clientAPK, clientBPK} {
		if _, err := db.Exec(`INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)`, pk); err != nil {
			t.Fatalf("seed client: %v", err)
		}
	}

	// Run server self-backup first so an OwnerIDSystemSelfBackup (client_id=0, special=1) blob exists.
	eng.RunSelfBackup(ctx)
	eng.Wait()

	var sysSelfBackupHash string
	if err := db.QueryRow(`SELECT blob_hash FROM blob_owners WHERE client_id = ? LIMIT 1`, OwnerIDSystemSelfBackup).Scan(&sysSelfBackupHash); err != nil {
		t.Fatalf("expected OwnerIDSystemSelfBackup blob: %v", err)
	}

	// Fresh admin calling BackupServer.ListSpecialItems before ever uploading must NOT see OwnerIDSystemSelfBackup (client_id=0)!
	adminServerStub := rpc.BackupServer(capnp.NewClient(NewRPCHandler(eng, adminPK).NewServer()))
	defer adminServerStub.Release()
	adminSpecFut, adminSpecRel := adminServerStub.ListSpecialItems(ctx, nil)
	adminSpecRes, err := adminSpecFut.Struct()
	if err != nil {
		adminSpecRel()
		t.Fatalf("admin ListSpecialItems: %v", err)
	}
	adminSpecItems, _ := adminSpecRes.Items()
	if adminSpecItems.Len() != 0 {
		adminSpecRel()
		t.Fatalf("fresh admin must NOT match OwnerIDSystemSelfBackup (client_id=0), got %d item(s)", adminSpecItems.Len())
	}
	adminSpecRel()

	// Seed Client A private blob, shared A+B blob, and Client A special recovery blob.
	makeBlob := func(s string, special bool) rpc.ItemData {
		b := []byte(s)
		h := hex.EncodeToString(crypto.Hash(b))
		return rpc.ItemData{Meta: rpc.Metadata{Hash: h, Size: int64(len(b)), IsSpecial: special}, Data: b}
	}
	privA := makeBlob("secret-only-client-A", false)
	specA := makeBlob("recovery-bundle-only-client-A", true)
	sharedAB := makeBlob("shared-chunk-A-and-B", false)

	for _, it := range []rpc.ItemData{privA, specA, sharedAB} {
		if _, err := eng.OfferClientItems(ctx, clientAPK, []rpc.Metadata{it.Meta}); err != nil {
			t.Fatalf("OfferClientItems A: %v", err)
		}
		if err := eng.IngestItems(ctx, clientAPK, []rpc.ItemData{it}, false); err != nil {
			t.Fatalf("IngestItems A: %v", err)
		}
	}
	if _, err := eng.OfferClientItems(ctx, clientBPK, []rpc.Metadata{sharedAB.Meta}); err != nil {
		t.Fatalf("OfferClientItems B shared: %v", err)
	}

	// 1. Cap'n Proto BackupServer.DownloadItems RPC MUST enforce per-client blob_owners isolation!
	clientBStub := rpc.BackupServer(capnp.NewClient(NewRPCHandler(eng, clientBPK).NewServer()))
	defer clientBStub.Release()

	wantRequested := []string{privA.Meta.Hash, specA.Meta.Hash, sysSelfBackupHash, sharedAB.Meta.Hash}
	dlFut, dlRel := clientBStub.DownloadItems(ctx, func(p rpc.BackupServer_downloadItems_Params) error {
		cs, err := p.NewChecksums(int32(len(wantRequested)))
		if err != nil {
			return err
		}
		for i, h := range wantRequested {
			hb, _ := hex.DecodeString(h)
			_ = cs.Set(i, hb)
		}
		return nil
	})
	defer dlRel()

	dlRes, err := dlFut.Struct()
	if err != nil {
		t.Fatalf("BackupServer.DownloadItems(B): %v", err)
	}
	gotItems, _ := dlRes.Items()
	gotMissing, _ := dlRes.Missing()
	if gotItems.Len() != 1 {
		t.Fatalf("security violation: Client B received %d items via Cap'n Proto DownloadItems, want strictly 1 (sharedAB only)", gotItems.Len())
	}
	retMeta, _ := gotItems.At(0).Meta()
	retHashBytes, _ := retMeta.Checksum()
	if hex.EncodeToString(retHashBytes) != sharedAB.Meta.Hash {
		t.Fatalf("unexpected item returned to Client B: %x", retHashBytes)
	}
	if gotMissing.Len() != 3 {
		t.Fatalf("expected 3 denied hashes reported missing to Client B, got %d", gotMissing.Len())
	}

	// 2. Incoming P2P peer connection (LookupClientAuth + PeerNode.Announce) must NOT pollute clients,
	//    must NOT pass client upload auth, and PeerNode.ListSpecialItems / PeerNode.OfferItems must
	//    operate on hosted_shards (never client blobs), even if a peer row also exists in clients!
	if exists, _, _, _ := eng.LookupClientAuth(ctx, peerBPK); exists {
		t.Fatalf("expected unknown peer not to exist in clients")
	}
	peerID, err := eng.AnnouncePeer(ctx, peerBPK, "/ip4/203.0.113.10/tcp/8080", "peer-b", "dht")
	if err != nil || peerID <= 0 {
		t.Fatalf("AnnouncePeer: id=%d err=%v", peerID, err)
	}

	// Known P2P peer attempting client BackupServer uploads MUST be rejected AND must not insert into clients!
	peerAsClientStub := rpc.BackupServer(capnp.NewClient(NewRPCHandler(eng, peerBPK).NewServer()))
	defer peerAsClientStub.Release()
	evilBlob := makeBlob("unapproved-peer-posing-as-client", false)
	if err := eng.AuthorizeAndCheckQuota(ctx, peerBPK, int64(len(evilBlob.Data))); err == nil {
		t.Fatalf("security violation: unapproved P2P peer passed AuthorizeAndCheckQuota for client blobs")
	}
	offerFut, offerRel := peerAsClientStub.OfferItems(ctx, func(p rpc.BackupServer_offerItems_Params) error {
		list, _ := p.NewItems(1)
		cm, _ := rpc.MetadataToCapnp(p.Segment(), evilBlob.Meta)
		_ = list.Set(0, cm)
		return nil
	})
	if _, err := offerFut.Struct(); err == nil {
		offerRel()
		t.Fatalf("security violation: P2P peer allowed to call BackupServer.OfferItems as a client")
	}
	offerRel()

	var peerInClients int
	_ = db.QueryRow(`SELECT COUNT(*) FROM clients WHERE public_key = ?`, peerBPK).Scan(&peerInClients)
	if peerInClients != 0 {
		t.Fatalf("expected 0 rows in clients for P2P peer, got %d", peerInClients)
	}

	// Host a regular piece and a special mirrored rescue shard on behalf of Peer B.
	hostedRegularHash := hex.EncodeToString(crypto.Hash([]byte("peer-b-hosted-rs-piece")))
	hostedRescueHash := hex.EncodeToString(crypto.Hash([]byte("peer-b-hosted-rescue-shard")))
	if _, err := db.Exec(`
		INSERT INTO hosted_shards (hash, size, peer_id, is_special, piece_index, parent_shard_hash, sequence, total_pieces, ref_count)
		VALUES (?, 1024, ?, 0, 2, 'parent-rs', 100, 14, 1),
		       (?, 2048, ?, 1, 0, 'parent-rescue', 777, 1, 1)
	`, hostedRegularHash, peerID, hostedRescueHash, peerID); err != nil {
		t.Fatalf("seed hosted_shards: %v", err)
	}

	// Even if a legacy database had polluted peerBPK into clients as 'pending', PeerNode RPCs MUST still query hosted_shards!
	if _, err := db.Exec(`INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'pending', 0)`, peerBPK); err != nil {
		t.Fatalf("simulate legacy polluted clients row: %v", err)
	}

	peerNodeStub := rpc.PeerNode(capnp.NewClient(NewRPCHandler(eng, peerBPK).NewServer()))
	defer peerNodeStub.Release()

	// 2a. PeerNode.ListSpecialItems (used by `server recover`) returns Peer B's rescue shard!
	pSpecFut, pSpecRel := peerNodeStub.ListSpecialItems(ctx, nil)
	pSpecRes, err := pSpecFut.Struct()
	if err != nil {
		pSpecRel()
		t.Fatalf("PeerNode.ListSpecialItems: %v", err)
	}
	pSpecList, _ := pSpecRes.Items()
	if pSpecList.Len() != 1 {
		pSpecRel()
		t.Fatalf("expected PeerNode.ListSpecialItems to return 1 hosted rescue shard even with legacy clients row, got %d", pSpecList.Len())
	}
	gotRescueMeta := rpc.MetadataFromCapnp(pSpecList.At(0))
	pSpecRel()
	if gotRescueMeta.Hash != hostedRescueHash || gotRescueMeta.SequenceNumber != 777 {
		t.Fatalf("unexpected hosted rescue metadata: %+v", gotRescueMeta)
	}

	// 2b. PeerNode.OfferItems with Size==0 (used by AuditPeerPieces) checks hosted_shards, returning 0 missing!
	auditFut, auditRel := peerNodeStub.OfferItems(ctx, func(p rpc.PeerNode_offerItems_Params) error {
		list, _ := p.NewItems(2)
		cm0, _ := rpc.MetadataToCapnp(p.Segment(), rpc.Metadata{Hash: hostedRegularHash, Size: 0, Type: 1})
		cm1, _ := rpc.MetadataToCapnp(p.Segment(), rpc.Metadata{Hash: hostedRescueHash, Size: 0, Type: 1})
		_ = list.Set(0, cm0)
		_ = list.Set(1, cm1)
		return nil
	})
	auditRes, err := auditFut.Struct()
	if err != nil {
		auditRel()
		t.Fatalf("PeerNode.OfferItems audit: %v", err)
	}
	neededAudit, _ := auditRes.NeededIndices()
	if neededAudit.Len() != 0 {
		auditRel()
		t.Fatalf("AuditPeerPieces via PeerNode.OfferItems falsely reported hosted pieces missing: len=%d", neededAudit.Len())
	}
	auditRel()

	// 3. Re-running InitDB cleans up the legacy polluted 'pending' peer row from clients automatically!
	reopenedDB, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("reopen InitDB: %v", err)
	}
	defer reopenedDB.Close()
	_ = reopenedDB.QueryRow(`SELECT COUNT(*) FROM clients WHERE public_key = ?`, peerBPK).Scan(&peerInClients)
	if peerInClients != 0 {
		t.Fatalf("expected InitDB migration to purge legacy polluted 'pending' peer row from clients, still got %d", peerInClients)
	}
}

func TestBugBPeerUploadQuotasStatusChecksAndHostedShardIsolation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	const pieceSize = 1024
	eng := NewEngine(EngineConfig{
		DB:                   db,
		BlobStoreDir:         filepath.Join(dir, "blobs"),
		SpoolDir:             filepath.Join(dir, "spool"),
		QueueDir:             filepath.Join(dir, "queue"),
		DataShards:           2,
		ParityShards:         1,
		ShardSize:            2 * pieceSize, // PieceSize() == 1024 bytes
		BasePieceBuffer:      2,             // Unvetted peer buffer = 2 * 1024 = 2048 bytes
		MaxConcurrentStreams: 4,
	})
	defer eng.Wait()

	runStreamBatch := func(callerPK string, items []rpc.StreamItem, expectPullResponse bool) ([][]byte, byte) {
		t.Helper()
		clientConn, serverConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer serverConn.Close()
			recv := rpc.NewStreamReceiver(serverConn)
			hdr, hdrErr := recv.ReadBatchHeader()
			if hdrErr != nil {
				return
			}
			eng.handleUnifiedBatch(ctx, "", callerPK, serverConn, recv, hdr)
		}()

		sender := rpc.NewStreamSender(clientConn)
		if sendErr := sender.SendBatch(ctx, items); sendErr != nil {
			_ = clientConn.Close()
			<-done
			t.Fatalf("SendBatch: %v", sendErr)
		}

		var pulled [][]byte
		if expectPullResponse {
			respRecv := rpc.NewStreamReceiver(clientConn)
			// Note: on auth/error, server skips response batch and writes 1-byte non-zero status directly!
			var peek [1]byte
			if _, rErr := io.ReadFull(clientConn, peek[:]); rErr != nil {
				_ = clientConn.Close()
				<-done
				t.Fatalf("read status/header first byte: %v", rErr)
			}
			if peek[0] != 0 && peek[0] <= 3 {
				// Direct 1-byte error status without pull batch header (magic starts with 'T' = 0x54).
				_ = clientConn.Close()
				<-done
				return nil, peek[0]
			}
			chained := io.MultiReader(bytes.NewReader(peek[:]), clientConn)
			respRecv = rpc.NewStreamReceiver(chained)
			if rErr := respRecv.ReceiveBatch(ctx, func(h rpc.StreamItemHeader, r io.Reader) error {
				b, readErr := io.ReadAll(r)
				if readErr != nil {
					return readErr
				}
				pulled = append(pulled, b)
				return nil
			}); rErr != nil {
				_ = clientConn.Close()
				<-done
				t.Fatalf("ReceiveBatch pull response: %v", rErr)
			}
		}

		var status [1]byte
		if _, rErr := io.ReadFull(clientConn, status[:]); rErr != nil {
			_ = clientConn.Close()
			<-done
			t.Fatalf("read status byte: %v", rErr)
		}
		_ = clientConn.Close()
		<-done
		return pulled, status[0]
	}

	makePiece := func(fill byte) ([]byte, [32]byte, string) {
		data := bytes.Repeat([]byte{fill}, pieceSize)
		var h [32]byte
		copy(h[:], crypto.Hash(data))
		return data, h, hex.EncodeToString(h[:])
	}

	// 1. Discovered DHT peer is allowed within BasePieceBuffer (2 pieces) for adoption/rescue,
	//    but strictly capped beyond (myPiecesOnPeer + BasePieceBuffer) * PieceSize!
	peerAPK := strings.Repeat("a1", 48)
	if _, err := eng.AnnouncePeer(ctx, peerAPK, "/ip4/198.51.100.10/tcp/8080", "", "dht"); err != nil {
		t.Fatalf("AnnouncePeer A: %v", err)
	}
	var statusA string
	_ = db.QueryRowContext(ctx, "SELECT status FROM peers WHERE public_key = ?", peerAPK).Scan(&statusA)
	if statusA != "discovered" {
		t.Fatalf("expected DHT announced peer status='discovered', got %q", statusA)
	}

	// Zero or negative piece sizes must be rejected so callers cannot bypass quota accounting.
	_, _, zeroHex := makePiece(0x01)
	if err := eng.PreparePeerUpload(ctx, peerAPK, []rpc.Metadata{{Hash: zeroHex, Size: 0, Type: 1}}); err == nil {
		t.Fatalf("expected PreparePeerUpload with Size=0 to be rejected")
	}
	if _, err := eng.OfferPeerItems(ctx, peerAPK, []rpc.Metadata{
		{Hash: zeroHex, Size: 2 * pieceSize, Type: 1},
		{Hash: zeroHex, Size: -2 * pieceSize, Type: 1},
	}); err == nil {
		t.Fatalf("expected OfferPeerItems with negative piece size to be rejected")
	}

	p1Data, p1Arr, p1Hex := makePiece(0x11)
	p2Data, p2Arr, p2Hex := makePiece(0x22)
	p3Data, p3Arr, p3Hex := makePiece(0x33)

	// Pre-reserve both [p1, p2] AND [p3] before pushing any bytes to also test TOCTOU quota check in finalizePeerShard!
	if err := eng.PreparePeerUpload(ctx, peerAPK, []rpc.Metadata{
		{Hash: p1Hex, Size: pieceSize, Type: 1},
		{Hash: p2Hex, Size: pieceSize, Type: 1},
	}); err != nil {
		t.Fatalf("PreparePeerUpload within discovered buffer failed: %v", err)
	}
	if err := eng.PreparePeerUpload(ctx, peerAPK, []rpc.Metadata{
		{Hash: p3Hex, Size: pieceSize, Type: 1},
	}); err != nil {
		t.Fatalf("concurrent PreparePeerUpload before push should succeed, then fail at finalizePeerShard: %v", err)
	}

	// Push p1 + p2 -> fills the 2-piece (2048-byte) discovered peer buffer.
	_, st := runStreamBatch(peerAPK, []rpc.StreamItem{
		{Header: rpc.StreamItemHeader{OpCode: rpc.OpCodePush, Flags: rpc.FlagTypePeerShard, Size: pieceSize, Hash: p1Arr}, Data: bytes.NewReader(p1Data)},
		{Header: rpc.StreamItemHeader{OpCode: rpc.OpCodePush, Flags: rpc.FlagTypePeerShard, Size: pieceSize, Hash: p2Arr}, Data: bytes.NewReader(p2Data)},
	}, false)
	if st != 0 {
		t.Fatalf("expected discovered peer push within BasePieceBuffer to succeed (status 0), got %d", st)
	}

	// Pushing p3 (even though PreparePeerUpload ran earlier!) MUST be rejected at finalizePeerShard with status=3!
	_, st = runStreamBatch(peerAPK, []rpc.StreamItem{
		{Header: rpc.StreamItemHeader{OpCode: rpc.OpCodePush, Flags: rpc.FlagTypePeerShard, Size: pieceSize, Hash: p3Arr}, Data: bytes.NewReader(p3Data)},
	}, false)
	if st != 3 {
		t.Fatalf("expected over-quota discovered peer push to fail with status=3, got %d", st)
	}

	// Subsequent PreparePeerUpload, OfferPeerItems, and UploadPeerItems for p3 must all fail quota check!
	if err := eng.PreparePeerUpload(ctx, peerAPK, []rpc.Metadata{{Hash: p3Hex, Size: pieceSize, Type: 1}}); err == nil {
		t.Fatalf("expected PreparePeerUpload over discovered peer buffer to be rejected")
	}
	if _, err := eng.OfferPeerItems(ctx, peerAPK, []rpc.Metadata{{Hash: p3Hex, Size: pieceSize, Type: 1}}); err == nil {
		t.Fatalf("expected OfferPeerItems over discovered peer buffer to be rejected")
	}
	if err := eng.UploadPeerItems(ctx, peerAPK, []rpc.ItemData{{Meta: rpc.Metadata{Hash: p3Hex, Size: pieceSize, Type: 1}, Data: p3Data}}); err == nil {
		t.Fatalf("expected UploadPeerItems over discovered peer buffer to be rejected")
	}
	// Read-only Size==0 existence audit MUST still work even when Peer A is at 100% of its upload buffer!
	auditPlan, err := eng.OfferPeerItems(ctx, peerAPK, []rpc.Metadata{{Hash: p1Hex, Size: 0, Type: 1}, {Hash: p3Hex, Size: 0, Type: 1}})
	if err != nil {
		t.Fatalf("read-only OfferPeerItems audit failed at full quota: %v", err)
	}
	if len(auditPlan.NeededIndices) != 1 || auditPlan.NeededIndices[0] != 1 {
		t.Fatalf("unexpected audit NeededIndices: %v (want [1])", auditPlan.NeededIndices)
	}

	// 2. Cross-peer hosted shard pull isolation: Peer B and unregistered callers CANNOT pull Peer A's hosted shards!
	peerBPK := strings.Repeat("b2", 48)
	if _, err := db.ExecContext(ctx, "INSERT INTO peers (public_key, ip_address, status, source, is_manual) VALUES (?, '/ip4/198.51.100.20/tcp/8080', 'trusted', 'manual', 1)", peerBPK); err != nil {
		t.Fatalf("insert peer B: %v", err)
	}

	// 2a. Peer B tries to pull Peer A's p1 over /tbr/stream/2.0.0 -> rejected with status=3!
	pulledB, st := runStreamBatch(peerBPK, []rpc.StreamItem{
		{Header: rpc.StreamItemHeader{OpCode: rpc.OpCodePull, Flags: rpc.FlagTypePeerShard, Hash: p1Arr}, Data: bytes.NewReader(nil)},
	}, true)
	if st != 3 || len(pulledB) != 0 {
		t.Fatalf("expected Peer B stream pull of Peer A's shard to fail with status=3 and 0 items, got status=%d items=%d", st, len(pulledB))
	}

	// 2b. Unregistered stranger tries to pull Peer A's p1 over /tbr/stream/2.0.0 -> rejected with status=3!
	strangerPK := strings.Repeat("f9", 48)
	pulledStranger, st := runStreamBatch(strangerPK, []rpc.StreamItem{
		{Header: rpc.StreamItemHeader{OpCode: rpc.OpCodePull, Flags: rpc.FlagTypePeerShard, Hash: p1Arr}, Data: bytes.NewReader(nil)},
	}, true)
	if st != 3 || len(pulledStranger) != 0 {
		t.Fatalf("expected unregistered stream pull to fail with status=3, got status=%d items=%d", st, len(pulledStranger))
	}

	// 2c. Peer B tries Cap'n Proto PeerNode.DownloadItems for Peer A's p1 -> returns 0 items and p1 in missing!
	peerBStub := rpc.PeerNode(capnp.NewClient(NewRPCHandler(eng, peerBPK).NewServer()))
	defer peerBStub.Release()
	dlBFut, dlBRel := peerBStub.DownloadItems(ctx, func(p rpc.PeerNode_downloadItems_Params) error {
		cl, _ := p.NewChecksums(1)
		_ = cl.Set(0, p1Arr[:])
		return nil
	})
	dlBRes, err := dlBFut.Struct()
	if err != nil {
		dlBRel()
		t.Fatalf("Peer B PeerNode.DownloadItems: %v", err)
	}
	dlBItems, _ := dlBRes.Items()
	dlBMissing, _ := dlBRes.Missing()
	if dlBItems.Len() != 0 || dlBMissing.Len() != 1 {
		dlBRel()
		t.Fatalf("expected Peer B PeerNode.DownloadItems to get 0 items and 1 missing, got items=%d missing=%d", dlBItems.Len(), dlBMissing.Len())
	}
	dlBRel()

	// 2d. Peer A (the legitimate owner!) pulls p1 over BOTH /tbr/stream/2.0.0 and PeerNode.DownloadItems -> succeeds!
	pulledA, st := runStreamBatch(peerAPK, []rpc.StreamItem{
		{Header: rpc.StreamItemHeader{OpCode: rpc.OpCodePull, Flags: rpc.FlagTypePeerShard, Hash: p1Arr}, Data: bytes.NewReader(nil)},
	}, true)
	if st != 0 || len(pulledA) != 1 || !bytes.Equal(pulledA[0], p1Data) {
		t.Fatalf("expected owning Peer A stream pull to return exact piece bytes (status=0), got status=%d items=%d", st, len(pulledA))
	}

	peerAStub := rpc.PeerNode(capnp.NewClient(NewRPCHandler(eng, peerAPK).NewServer()))
	defer peerAStub.Release()
	dlAFut, dlARel := peerAStub.DownloadItems(ctx, func(p rpc.PeerNode_downloadItems_Params) error {
		cl, _ := p.NewChecksums(1)
		_ = cl.Set(0, p1Arr[:])
		return nil
	})
	dlARes, err := dlAFut.Struct()
	if err != nil {
		dlARel()
		t.Fatalf("Peer A PeerNode.DownloadItems: %v", err)
	}
	dlAItems, _ := dlARes.Items()
	if dlAItems.Len() != 1 {
		dlARel()
		t.Fatalf("expected owning Peer A PeerNode.DownloadItems to return 1 item, got %d", dlAItems.Len())
	}
	gotAData, _ := dlAItems.At(0).Data()
	if !bytes.Equal(gotAData, p1Data) {
		dlARel()
		t.Fatalf("owning Peer A PeerNode.DownloadItems payload mismatch")
	}
	dlARel()

	// 3. Blocked & Rejected peer enforcement across all upload/download/announce/challenge paths.
	rejectedPK := strings.Repeat("c3", 48)
	_, _ = db.ExecContext(ctx, "INSERT INTO peers (public_key, ip_address, status) VALUES (?, '/ip4/198.51.100.30/tcp/8080', 'rejected')", rejectedPK)
	if err := eng.PreparePeerUpload(ctx, rejectedPK, []rpc.Metadata{{Hash: p3Hex, Size: pieceSize, Type: 1}}); err == nil {
		t.Fatalf("expected rejected peer PreparePeerUpload to fail")
	}
	if _, err := eng.OfferPeerItems(ctx, rejectedPK, []rpc.Metadata{{Hash: p1Hex, Size: 0, Type: 1}}); err == nil {
		t.Fatalf("expected rejected peer OfferPeerItems to fail")
	}

	// Block Peer A -> even though Peer A owns p1, all operations (announce, audit, challenge, upload, pull) must now be denied!
	_, _ = db.ExecContext(ctx, "UPDATE peers SET status = 'blocked' WHERE public_key = ?", peerAPK)
	if _, err := eng.AnnouncePeer(ctx, peerAPK, "/ip4/198.51.100.10/tcp/8080", "", "dht"); err == nil {
		t.Fatalf("expected blocked peer AnnouncePeer to fail")
	}
	if _, err := eng.OfferPeerItems(ctx, peerAPK, []rpc.Metadata{{Hash: p1Hex, Size: 0, Type: 1}}); err == nil {
		t.Fatalf("expected blocked peer OfferPeerItems audit to fail")
	}
	if _, err := eng.ChallengePiece(ctx, peerAPK, p1Arr[:], 0); err == nil {
		t.Fatalf("expected blocked peer ChallengePiece to fail")
	}
	if _, _, err := eng.GetHostedItemsForPeer(ctx, peerAPK, []string{p1Hex}); err == nil {
		t.Fatalf("expected blocked peer GetHostedItemsForPeer to fail")
	}
	if _, st := runStreamBatch(peerAPK, []rpc.StreamItem{
		{Header: rpc.StreamItemHeader{OpCode: rpc.OpCodePull, Flags: rpc.FlagTypePeerShard, Hash: p1Arr}, Data: bytes.NewReader(nil)},
	}, true); st != 3 {
		t.Fatalf("expected blocked peer stream pull to fail with status=3, got %d", st)
	}

	// 4. Trusted peer contract quota and non_renewing / expired enforcement.
	var peerBID int64
	_ = db.QueryRowContext(ctx, "SELECT id FROM peers WHERE public_key = ?", peerBPK).Scan(&peerBID)
	eng.applyAgreedContract(ctx, peerBID, pieceSize, 3600) // Active contract capped at 1 piece (1024 bytes)

	p4Data, _, p4Hex := makePiece(0x44)
	p5Data, _, p5Hex := makePiece(0x55)
	if err := eng.UploadPeerItems(ctx, peerBPK, []rpc.ItemData{{Meta: rpc.Metadata{Hash: p4Hex, Size: pieceSize, Type: 1}, Data: p4Data}}); err != nil {
		t.Fatalf("trusted peer upload within contract quota failed: %v", err)
	}
	if err := eng.PreparePeerUpload(ctx, peerBPK, []rpc.Metadata{{Hash: p5Hex, Size: pieceSize, Type: 1}}); err == nil {
		t.Fatalf("expected trusted peer PreparePeerUpload exceeding contract quota to fail")
	}
	if err := eng.UploadPeerItems(ctx, peerBPK, []rpc.ItemData{{Meta: rpc.Metadata{Hash: p5Hex, Size: pieceSize, Type: 1}, Data: p5Data}}); err == nil {
		t.Fatalf("expected trusted peer UploadPeerItems exceeding contract quota to fail")
	}

	// Increase contract quota, then mark contract non_renewing -> regular RS pieces rejected, special rescue shard allowed until expiry!
	eng.applyAgreedContract(ctx, peerBID, 4*pieceSize, 3600)
	_, _ = db.ExecContext(ctx, "UPDATE peer_contracts SET status = ? WHERE peer_id = ?", ContractStatusNonRenewing, peerBID)
	if err := eng.PreparePeerUpload(ctx, peerBPK, []rpc.Metadata{{Hash: p5Hex, Size: pieceSize, Type: 1, IsSpecial: false}}); err == nil {
		t.Fatalf("expected non_renewing contract to reject new regular RS piece upload")
	}
	if err := eng.PreparePeerUpload(ctx, peerBPK, []rpc.Metadata{{Hash: p5Hex, Size: pieceSize, Type: 1, IsSpecial: true}}); err != nil {
		t.Fatalf("expected non_renewing contract to still permit mirrored IsSpecial rescue shard until expiry: %v", err)
	}
	_, _ = db.ExecContext(ctx, "UPDATE peer_contracts SET status = ? WHERE peer_id = ?", ContractStatusExpired, peerBID)
	if err := eng.PreparePeerUpload(ctx, peerBPK, []rpc.Metadata{{Hash: p5Hex, Size: pieceSize, Type: 1, IsSpecial: true}}); err == nil {
		t.Fatalf("expected expired contract to reject all new uploads")
	}
}
