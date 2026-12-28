<?php

declare(strict_types=1);

namespace Allkiri\Tests\Support\Container;

use Allkiri\Container\Zip\ZipEntry;

/**
 * Writes an archive as told, sound or not.
 *
 * ZipWriter only makes archives that read one way, and corrects what it copies.
 * The reader has to be shown the others.
 */
final class RawZip
{
    /**
     * @param ZipEntry|string ...$parts an entry, or bytes the central directory says nothing about
     */
    public static function of(ZipEntry|string ...$parts): string
    {
        $bytes = '';
        $directory = '';
        $count = 0;
        foreach ($parts as $part) {
            if ($part instanceof ZipEntry) {
                $directory .= self::directoryRecord($part, \strlen($bytes));
                ++$count;
            }
            $bytes .= $part instanceof ZipEntry ? self::localRecord($part) : $part;
        }

        return $bytes . $directory . "PK\x05\x06" . pack('vvvvVVv', 0, 0, $count, $count, \strlen($directory), \strlen($bytes), 0);
    }

    public static function stored(string $name, string $content, int $flags = 0, string $localExtra = '', string $centralExtra = ''): ZipEntry
    {
        return new ZipEntry($name, ZipEntry::METHOD_STORE, $flags, crc32($content), \strlen($content), \strlen($content), 0, 0x21, $content, $localExtra, $centralExtra);
    }

    /**
     * @param string $behind bytes counted as the entry's, after its compressed content has ended
     */
    public static function deflated(string $name, string $content, string $behind = '', int $flags = 0): ZipEntry
    {
        $data = gzdeflate($content, 9) . $behind;

        return new ZipEntry($name, ZipEntry::METHOD_DEFLATE, $flags, crc32($content), \strlen($data), \strlen($content), 0, 0x21, $data);
    }

    /**
     * An entry as a streaming reader meets it. With the data descriptor flag
     * the header leaves the checksum and sizes at zero and they follow the data.
     */
    public static function localRecord(ZipEntry $entry): string
    {
        $summary = pack('VVV', $entry->crc32, \strlen($entry->compressedData), $entry->uncompressedSize);

        return "PK\x03\x04"
            . pack('vvvvv', 20, $entry->flags, $entry->method, $entry->dosTime, $entry->dosDate)
            . ($entry->hasDataDescriptor() ? str_repeat("\0", 12) : $summary)
            . pack('vv', \strlen($entry->name), \strlen($entry->localExtra))
            . $entry->name . $entry->localExtra . $entry->compressedData
            . ($entry->hasDataDescriptor() ? "PK\x07\x08" . $summary : '');
    }

    /**
     * Info-ZIP's Unicode Path extra field, which gives the entry a second name.
     */
    public static function unicodePath(string $name, string $secondName): string
    {
        $data = "\x01" . pack('V', crc32($name)) . $secondName;

        return pack('vv', 0x7075, \strlen($data)) . $data;
    }

    private static function directoryRecord(ZipEntry $entry, int $offset): string
    {
        return "PK\x01\x02"
            . pack(
                'vvvvvvVVVvvvvvVV',
                $entry->versionMadeBy,
                20,
                $entry->flags,
                $entry->method,
                $entry->dosTime,
                $entry->dosDate,
                $entry->crc32,
                \strlen($entry->compressedData),
                $entry->uncompressedSize,
                \strlen($entry->name),
                \strlen($entry->centralExtra),
                0,
                0,
                0,
                0,
                $offset,
            )
            . $entry->name . $entry->centralExtra;
    }
}
