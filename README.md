# kith-sdk

The engine of [Kith](https://github.com/vpavlin/kith), the local-first, end-to-end-encrypted address
book on Logos/Loam, as a TypeScript library for React Native (Expo) apps. An app that includes it reads
and writes the same contact books as the Kith app: same wire format, same encryption, same signed event
log, same sync over the device's shared Loam node.

It is the mobile half of Kith's SDK. On desktop, a Basecamp module uses the `kith` core module instead
(`listContacts`, `searchContacts`, `getContact`, `findByAddress`, `addContact`, `editContact`).

## What's in it

| File | What |
|---|---|
| `contacts.ts` | The app-facing API: create, join and share books, add/edit/delete/search contacts, `findByAddress`, start syncing, `onChange`, `setAppId` |
| `store.ts` | Local storage of each book's event log + the folded contacts (AsyncStorage, chunked) |
| `engine.ts` | The pure fold: event log → contacts. Identical to Kith's C++ fold (parity-tested in the Kith repo) |
| `kith-sync.ts`, `catchup.ts` | Sync over Loam: sealed messages, catch-up for devices that were offline |
| `crypto.ts`, `crypto-derive.ts`, `identity.ts` | Per-book encryption keys, device signing identity |
| `vcard.ts` | vCard import/export |
| `loam-transport-pkg/` | [loam-transport](https://github.com/vpavlin/loam-transport) (submodule): the shared delivery node client |

## Using it

Mount it as a submodule (the Kith app has it at `mobile/src/lib`; an app with its own `src/lib` can use
another path, e.g. `src/kith`):

```sh
git submodule add https://github.com/vpavlin/kith-sdk mobile/src/kith
git submodule update --init --recursive
```

Install the peer dependencies in `package.json` and register loam-transport's Expo config plugin in
`app.json` (`./src/kith/loam-transport-pkg/plugins/withDeliveryClient.js`). Then:

```ts
import { setAppId, startSyncing, joinFromInvite, searchContacts, onChange } from "./src/kith/contacts";
import { store } from "./src/kith/store";

setAppId("myapp");               // before anything touches the transport: Loam sees your app, not "kith"
await startSyncing(true);        // true = through the phone's shared Loam node
const book = await joinFromInvite(kithInviteLink);
const people = await store.contactsFor(book!.id);   // or store.allContacts(), searchContacts(q)
onChange(() => { /* re-read */ });
```

**One transport per app.** If your app also embeds another engine that has its own copy of
loam-transport (for example [scala-sdk](https://github.com/vpavlin/scala-sdk)), make Metro resolve both
to one copy (a `resolveRequest` in `metro.config.js`); loam-transport since `9963f22` lets several
engines share it, each with its own receiver.

Kith owns who a person is; your app owns what it does with them (Kith ADR 0007). Store a contact's id
(and a name snapshot) in your own data rather than adding fields to Kith contacts.

## Changing it

The fold in `engine.ts` must stay identical to Kith's C++ fold. Change both together: commit here first,
then bump this submodule in the Kith repo and run its parity tests there.

Consumers: the Kith app, [Freequencies](https://github.com/vpavlin/freequencies).

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.
