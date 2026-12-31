// Package sealer provides streaming zstd compression and ChaCha20-Poly1305
// authenticated encryption for custom file formats.
//
// Each sealed stream generates a random per-file ephemeral key, wraps it with
// XChaCha20-Poly1305 under a caller-supplied [Key], writes a 112-byte format-v0
// header, and encrypts zstd-compressed output in indexed chunks. An optional
// unencrypted prefix is written ahead of the header and authenticated with the
// header as additional data on chunk 0.
//
// # Keys
//
// A [Key] pairs a public 32-byte identifier ([IDSize]) with a 32-byte secret
// key ([KeySize]). Use any 32-byte value or [PrintableID] for short ASCII
// names. Parse text-encoded keys with [ParseKey] or [ParseKeys], or bind a
// slice to [flag.Var] with [KeysVar].
//
// Never log [*Key] or [Keys], and never put secrets in flag defaults.
// [Key.String] and [Keys.String] serialize raw secret key bytes, which Go's
// flag package reads to display defaults in help text. Separately, flag echoes
// the raw rejected command-line argument on parse errors, even when the
// default slice is empty.
//
// # Sealing and opening
//
// Call [Seal] with the destination [io.Writer], a [Key], an optional public
// prefix, and [SealOptions]. Write plaintext to the returned [Writer], then
// call [Writer.Close] to flush zstd and emit the authenticated final chunk.
//
// To decrypt, read your own prefix first and pass the remaining [io.Reader]
// and exact prefix bytes to [Prepare]. Inspect [Openable.KeyID] to look up the
// matching [Key], then call [Openable.Open]. The sealed stream must extend to
// [io.EOF]; wrap embedded streams with [io.LimitReader]. Read the returned
// [Reader] all the way to [io.EOF] before trusting that the stream is complete.
//
// # Closing and failure handling
//
// Write sealed output to a temporary file or buffer and publish it only after
// all writes and [Writer.Close] succeed. Repeated calls to [Writer.Close] are
// idempotent and return the first result.
//
// If the plaintext source fails mid-stream, discard the temporary output
// without calling [Writer.Close] (which would mark partial data as complete)
// and do not reuse the destination [io.Writer], because the zstd encoder may
// still write to it in the background.
//
// # Zero values and concurrency
//
// A zero [SealOptions] is valid and selects [DefaultChunkSize] (32 KiB) and
// [crypto/rand.Reader]. A zero [Key] is not valid secret material; fill
// Key.Key from [crypto/rand.Reader] before sealing real data.
//
// [Writer] and [Reader] are single-goroutine streams and are not safe for
// concurrent calls. An initialized [Key] is read-only and safe to share across
// goroutines for concurrent [Seal] and [Openable.Open] calls.
package sealer
