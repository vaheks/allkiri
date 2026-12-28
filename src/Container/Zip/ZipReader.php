<?php

declare(strict_types=1);

namespace Allkiri\Container\Zip;

use Allkiri\Container\InvalidContainerException;
use Allkiri\Container\UnsupportedZipException;

/**
 * Reads a ZIP archive through its central directory, keeping the compressed
 * bytes of every entry so they can be re-emitted without re-compression.
 *
 * ext-zip would read the contents but not answer the questions an ASiC-E
 * validator must ask: which entry comes first, whether it is stored, whether
 * it carries extra fields.
 *
 * An archive that different readers could read differently is refused rather
 * than read one way: two entries with one name, an entry whose local header
 * disagrees with the central directory about its name, its method, its flags,
 * its checksum or its sizes, an extra field that gives an entry a second name,
 * entries that share bytes, bytes no entry accounts for, and an end record that
 * does not end the archive. A streaming reader walks the local headers and
 * never sees the central directory, so where the two disagree, or where the
 * directory is silent, it extracts something else. A validator that checks one
 * file while DigiDoc4 or an unzip tool shows another has reported on the wrong
 * document.
 *
 * SiVa and libdigidocpp refuse the same archives, with one exception: a name
 * beyond ASCII that is not marked as UTF-8 is read here, because allkiri wrote
 * such names up to 1.0.0. {@see \Allkiri\Container\AsicReader} reports it.
 *
 * @internal
 */
final class ZipReader
{
    private const SIGNATURE_EOCD = "PK\x05\x06";
    private const SIGNATURE_CENTRAL = "PK\x01\x02";
    private const SIGNATURE_LOCAL = "PK\x03\x04";
    private const SIGNATURE_ZIP64_LOCATOR = "PK\x06\x07";
    private const SIGNATURE_DATA_DESCRIPTOR = "PK\x07\x08";
    private const FLAG_ENCRYPTED = 0x0001;
    /** The two deflate options, a data descriptor and a UTF-8 name; no other flag has a place here. */
    private const ACCEPTED_FLAGS = 0x0002 | 0x0004 | ZipEntry::FLAG_DATA_DESCRIPTOR | ZipEntry::FLAG_UTF8_NAME;
    private const EXTRA_ZIP64 = 0x0001;
    private const EXTRA_UNICODE_PATH = 0x7075;
    private const MAX_COMMENT_LENGTH = 0xFFFF;
    private const UINT32_MAX = 0xFFFFFFFF;

    private function __construct() {}

    /**
     *
     * @throws InvalidContainerException
     * @return list<ZipEntry> in central-directory order, which is the order the entries were written
     */
    public static function read(string $bytes, ?InflationLimit $limit = null): array
    {
        // The container's own size is what the ratio is measured against, so
        // the budget belongs to the archive rather than to any one entry.
        $limit ??= new InflationLimit(\strlen($bytes));
        $eocdOffset = self::findEndOfCentralDirectory($bytes);
        if (str_contains(substr($bytes, max(0, $eocdOffset - 20), 20), self::SIGNATURE_ZIP64_LOCATOR)) {
            throw new UnsupportedZipException('ZIP64 archives are not supported');
        }
        $eocd = new Fields('vdiskNumber/vcentralDisk/vcountOnDisk/vcount/VcentralSize/VcentralOffset/vcommentLength', substr($bytes, $eocdOffset + 4, 18), 'end of central directory');
        if ($eocd->get('diskNumber') !== 0 || $eocd->get('centralDisk') !== 0) {
            throw new UnsupportedZipException('Multi-disk archives are not supported');
        }
        if ($eocd->get('count') === 0xFFFF || $eocd->get('centralOffset') === self::UINT32_MAX) {
            throw new UnsupportedZipException('ZIP64 archives are not supported');
        }
        // A record found inside a comment, or a directory that is not where the
        // record says, would be read one way here and another by a reader that
        // looks for it differently.
        if ($eocdOffset + 22 + $eocd->get('commentLength') !== \strlen($bytes)) {
            throw new InvalidContainerException('The end of central directory record does not end the archive');
        }
        if ($eocd->get('centralOffset') + $eocd->get('centralSize') !== $eocdOffset) {
            throw new InvalidContainerException('The central directory does not end where the end of central directory record begins');
        }
        if ($eocd->get('countOnDisk') !== $eocd->get('count')) {
            throw new InvalidContainerException('The end of central directory record counts the entries two ways');
        }

        $entries = [];
        $names = [];
        $spans = [];
        $offset = $eocd->get('centralOffset');
        for ($i = 0; $i < $eocd->get('count'); ++$i) {
            if (substr($bytes, $offset, 4) !== self::SIGNATURE_CENTRAL) {
                throw new InvalidContainerException(\sprintf('Central directory entry %d is malformed', $i));
            }
            $central = new Fields(
                'vversionMadeBy/vversionNeeded/vflags/vmethod/vtime/vdate/Vcrc32/VcompressedSize/VuncompressedSize/vnameLength/vextraLength/vcommentLength/vdiskStart/vinternalAttributes/VexternalAttributes/VlocalOffset',
                substr($bytes, $offset + 4, 42),
                \sprintf('central directory entry %d', $i),
            );
            $nameLength = $central->get('nameLength');
            $extraLength = $central->get('extraLength');
            $commentLength = $central->get('commentLength');
            $name = substr($bytes, $offset + 46, $nameLength);
            $centralExtra = substr($bytes, $offset + 46 + $nameLength, $extraLength);
            $comment = substr($bytes, $offset + 46 + $nameLength + $extraLength, $commentLength);
            $offset += 46 + $nameLength + $extraLength + $commentLength;

            // First, so that no message below quotes a name that is not text.
            if (!mb_check_encoding($name, 'UTF-8')) {
                throw new InvalidContainerException(\sprintf('The name of entry %d is not valid UTF-8', $i));
            }
            // libdigidocpp refuses this too. Readers disagree about which of
            // two entries with one name counts: allkiri kept the last, a
            // streaming reader sees the first.
            if (isset($names[$name])) {
                throw new InvalidContainerException(\sprintf('The archive holds more than one entry named "%s"', $name));
            }
            $names[$name] = true;

            if (($central->get('flags') & self::FLAG_ENCRYPTED) !== 0) {
                throw new UnsupportedZipException(\sprintf('Entry "%s" is encrypted', $name));
            }
            if (($central->get('flags') & ~self::ACCEPTED_FLAGS) !== 0) {
                throw new UnsupportedZipException(\sprintf('Entry "%s" has flags allkiri does not support: 0x%04x', $name, $central->get('flags')));
            }
            if ($central->get('diskStart') !== 0) {
                throw new UnsupportedZipException('Multi-disk archives are not supported');
            }
            if ($central->get('compressedSize') === self::UINT32_MAX || $central->get('uncompressedSize') === self::UINT32_MAX || $central->get('localOffset') === self::UINT32_MAX) {
                throw new UnsupportedZipException(\sprintf('Entry "%s" needs ZIP64', $name));
            }
            self::checkExtraFields($name, $centralExtra);
            if ($central->get('method') === ZipEntry::METHOD_STORE) {
                // Nothing in stored data marks its end, so a streaming reader
                // could only guess where the descriptor after it begins.
                if (($central->get('flags') & ZipEntry::FLAG_DATA_DESCRIPTOR) !== 0) {
                    throw new InvalidContainerException(\sprintf('Entry "%s" is stored and leaves its size to a data descriptor', $name));
                }
                if ($central->get('compressedSize') !== $central->get('uncompressedSize')) {
                    throw new InvalidContainerException(\sprintf('Entry "%s" is stored and has two different sizes', $name));
                }
            }
            if (str_ends_with($name, '/') && $central->get('uncompressedSize') !== 0) {
                throw new InvalidContainerException(\sprintf('Entry "%s" is a folder and holds content', $name));
            }

            [$entries[], $spans[$name]] = self::readLocal($bytes, $central, $name, $centralExtra, $comment, $limit);
        }
        if ($offset !== $eocdOffset) {
            throw new InvalidContainerException('The central directory holds more than the entries it counts');
        }
        self::accountForEveryByte($spans, $eocd->get('centralOffset'));

        return $entries;
    }

    /**
     * The entries lie end to end, from the first byte to the central directory.
     *
     * Two entries over the same data would make a change to one a change to the
     * other, and data running into the central directory is read as both. Bytes
     * that belong to no entry can hold one the directory does not list: nothing
     * here would mention it, and a reader that streams the archive returns it
     * like any other, under the name of a signed file if it was given that.
     *
     * @param array<string, array{int, int}> $spans each entry's local header offset and the offset past its data
     */
    private static function accountForEveryByte(array $spans, int $centralOffset): void
    {
        uasort($spans, static fn(array $a, array $b): int => $a[0] <=> $b[0]);
        $previousEnd = 0;
        $previousName = null;
        foreach ($spans as $name => [$start, $end]) {
            if ($start < $previousEnd) {
                throw new InvalidContainerException(\sprintf('Entries "%s" and "%s" share bytes', $previousName, $name));
            }
            if ($start > $previousEnd) {
                throw new InvalidContainerException(\sprintf('The archive holds data before entry "%s" that belongs to no entry', $name));
            }
            if ($end > $centralOffset) {
                throw new InvalidContainerException(\sprintf('Entry "%s" runs into the central directory', $name));
            }
            $previousEnd = $end;
            $previousName = $name;
        }
        if ($previousEnd !== $centralOffset) {
            throw new InvalidContainerException('The archive holds data before its central directory that belongs to no entry');
        }
    }

    /**
     * Extra fields may say what they like except give the entry another name,
     * which Info-ZIP's Unicode Path does and unzip follows, or other sizes.
     */
    private static function checkExtraFields(string $name, string $extra): void
    {
        $offset = 0;
        while ($offset < \strlen($extra)) {
            $field = new Fields('vid/vsize', substr($extra, $offset, 4), \sprintf('extra field of "%s"', $name));
            $offset += 4 + $field->get('size');
            if ($offset > \strlen($extra)) {
                throw new InvalidContainerException(\sprintf('Malformed extra field of "%s"', $name));
            }
            if ($field->get('id') === self::EXTRA_UNICODE_PATH) {
                throw new InvalidContainerException(\sprintf('Entry "%s" is given a second name by an extra field', $name));
            }
            if ($field->get('id') === self::EXTRA_ZIP64) {
                throw new UnsupportedZipException(\sprintf('Entry "%s" has a ZIP64 field, which is not supported', $name));
            }
        }
    }

    /**
     * @return array{ZipEntry, array{int, int}} the entry, and its local header offset with the offset past its data
     */
    private static function readLocal(string $bytes, Fields $central, string $name, string $centralExtra, string $comment, InflationLimit $limit): array
    {
        $offset = $central->get('localOffset');
        if (substr($bytes, $offset, 4) !== self::SIGNATURE_LOCAL) {
            throw new InvalidContainerException(\sprintf('Entry "%s" has no local header', $name));
        }
        $local = new Fields(
            'vversionNeeded/vflags/vmethod/vtime/vdate/Vcrc32/VcompressedSize/VuncompressedSize/vnameLength/vextraLength',
            substr($bytes, $offset + 4, 26),
            \sprintf('local header of "%s"', $name),
        );
        // A reader that walks the local headers, as a streaming one does, would
        // see this name rather than the one the central directory gives.
        $localName = substr($bytes, $offset + 30, $local->get('nameLength'));
        if ($localName !== $name) {
            throw new InvalidContainerException(\sprintf('Entry "%s" is named "%s" in its local header', $name, mb_scrub($localName, 'UTF-8')));
        }
        // What a streaming reader decides by: these say how to read the bytes
        // that follow, so the two headers must agree on them.
        if ($local->get('method') !== $central->get('method')) {
            throw new InvalidContainerException(\sprintf('Entry "%s" has a different compression method in its local header', $name));
        }
        if ($local->get('flags') !== $central->get('flags')) {
            throw new InvalidContainerException(\sprintf('Entry "%s" has different flags in its local header', $name));
        }
        $localExtra = substr($bytes, $offset + 30 + $local->get('nameLength'), $local->get('extraLength'));
        self::checkExtraFields($name, $localExtra);
        $compressedSize = $central->get('compressedSize');
        $dataOffset = $offset + 30 + $local->get('nameLength') + $local->get('extraLength');
        $data = substr($bytes, $dataOffset, $compressedSize);
        if (\strlen($data) !== $compressedSize) {
            throw new InvalidContainerException(\sprintf('Entry "%s" is truncated', $name));
        }
        $end = $dataOffset + $compressedSize;
        if (($central->get('flags') & ZipEntry::FLAG_DATA_DESCRIPTOR) === 0) {
            self::agree($name, 'local header', $local, $central, false);
        } else {
            // A writer that streams, as Java's does, knows these only after the
            // data: the local header leaves them at zero and a descriptor after
            // the data gives them. Both must agree with the directory.
            self::agree($name, 'local header', $local, $central, true);
            if (substr($bytes, $end, 4) === self::SIGNATURE_DATA_DESCRIPTOR) {
                $end += 4;
            }
            $descriptor = new Fields('Vcrc32/VcompressedSize/VuncompressedSize', substr($bytes, $end, 12), \sprintf('data descriptor of "%s"', $name));
            self::agree($name, 'data descriptor', $descriptor, $central, false);
            $end += 12;
        }

        $entry = new ZipEntry(
            $name,
            $central->get('method'),
            $central->get('flags'),
            $central->get('crc32'),
            $compressedSize,
            $central->get('uncompressedSize'),
            $central->get('time'),
            $central->get('date'),
            $data,
            $localExtra,
            $centralExtra,
            $comment,
            $central->get('externalAttributes'),
            $central->get('internalAttributes'),
            $central->get('versionMadeBy'),
            $central->get('versionNeeded'),
            $limit,
        );

        return [$entry, [$offset, $end]];
    }

    /**
     * @param bool $zeroAllowed a local header that defers to a data descriptor leaves these at zero
     */
    private static function agree(string $name, string $where, Fields $fields, Fields $central, bool $zeroAllowed): void
    {
        foreach (['crc32' => 'CRC-32', 'compressedSize' => 'compressed size', 'uncompressedSize' => 'size'] as $field => $description) {
            $value = $fields->get($field);
            if ($value !== $central->get($field) && !($zeroAllowed && $value === 0)) {
                throw new InvalidContainerException(\sprintf('Entry "%s" has a different %s in its %s', $name, $description, $where));
            }
        }
    }

    private static function findEndOfCentralDirectory(string $bytes): int
    {
        if (\strlen($bytes) < 22) {
            throw new InvalidContainerException('Not a ZIP archive: too short');
        }
        // The record sits within the last 22 bytes plus the archive comment,
        // so only that tail is searched, from its end backwards.
        $tailStart = max(0, \strlen($bytes) - 22 - self::MAX_COMMENT_LENGTH);
        $position = strrpos(substr($bytes, $tailStart), self::SIGNATURE_EOCD);
        if ($position === false) {
            throw new InvalidContainerException('Not a ZIP archive: no end of central directory');
        }

        return $tailStart + $position;
    }
}
