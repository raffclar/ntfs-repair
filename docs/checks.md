# What does it check

The stages follow the stages of Windows chkdsk.

| Stage | Checks |
| --- | --- |
| 0. Boot sector and system files | Primary and backup boot sectors, `$MFTMirr`, `$Volume` (dirty flag, version), `$LogFile` (clean or not), `$AttrDef`, `$UpCase` |
| 1. File records | Update sequence (torn writes), record headers, attribute headers, instance tags, runlists, sizes, `$ATTRIBUTE_LIST` and extension records, the `$MFT` bitmap |
| 2. Names and indexes | Every `$I30` B-tree (order, depth, down pointers, the `$BITMAP` of index blocks), every index entry against the record that it points to, records that no directory lists, link counts, directories that the root cannot reach, `$Extend` view indexes |
| 3. Security | `$Secure`: the `$SDS` stream and its mirror copy, the `$SII` and `$SDH` indexes, security ids that are not in `$Secure` |
| 4. Clusters | Cross-linked clusters, `$Bitmap` against the clusters that files use, `$BadClus` |
| 5. Surface scan | Optional (`--scan-clusters`): reads every cluster |

A repair rebuilds directory indexes from the file records, frees records that are damaged beyond
repair, recovers files that no directory lists into `found.000` (as chkdsk does), corrects link
counts, instance tags, security ids, both bitmaps, `$MFTMirr` and the boot sectors, and rebuilds
`$SII` and `$SDH`. It gives each file that shares cross-linked clusters its own copy of the data.
