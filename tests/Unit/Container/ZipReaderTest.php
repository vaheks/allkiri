<?php

declare(strict_types=1);

namespace Allkiri\Tests\Unit\Container;

use Allkiri\Container\AsicReader;
use Allkiri\Container\InvalidContainerException;
use Allkiri\Container\UnsupportedZipException;
use Allkiri\Container\Zip\ZipEntry;
use Allkiri\Container\Zip\ZipWriter;
use Allkiri\Exception\InvalidArgumentException;
use Allkiri\Tests\Support\Container\RawZip;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An archive that two readers could read differently is refused rather than
 * read one way, and so is one that disagrees with itself about its content.
 */
#[CoversNothing]
final class ZipReaderTest extends TestCase
{
    /**
     * Pairs of names of equal length, so one can be written over the other.
     *
     * @return iterable<string, array{string, string}>
     */
    public static function namePairs(): iterable
    {
        yield 'a data file' => ['leping.pdf', 'leping.pdX'];
        yield 'a signature file' => ['META-INF/signatures0.xml', 'META-INF/signatures9.xml'];
        yield 'the mimetype' => ['mimetype', 'mimetypX'];
    }

    #[DataProvider('namePairs')]
    public function testTwoEntriesWithOneNameAreRefused(string $name, string $other): void
    {
        // The writer will not make such an archive, so make a sound one and
        // give the second entry the first one's name in both of its headers.
        $sound = (new ZipWriter())
            ->addStored($name, 'the document that was checked')
            ->addStored($other, 'a document shown instead')
            ->build();
        $duplicated = str_replace($other, $name, $sound);
        self::assertSame(4, substr_count($duplicated, $name), 'both entries, both headers');

        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage(\sprintf('more than one entry named "%s"', $name));

        (new AsicReader())->read($duplicated);
    }

    public function testAnEntryNamedDifferentlyInItsLocalHeaderIsRefused(): void
    {
        $sound = (new ZipWriter())->addStored('leping.pdf', 'content')->build();
        // The local header comes first in the file, the central directory last.
        $position = strpos($sound, 'leping.pdf');
        self::assertIsInt($position);
        $mismatched = substr_replace($sound, 'lepinq.pdf', $position, \strlen('leping.pdf'));

        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage('Entry "leping.pdf" is named "lepinq.pdf" in its local header');

        (new AsicReader())->read($mismatched);
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function methods(): iterable
    {
        yield 'stored' => [ZipEntry::METHOD_STORE];
        yield 'deflated' => [ZipEntry::METHOD_DEFLATE];
    }

    #[DataProvider('methods')]
    public function testContentThatDoesNotMatchItsCrcIsRefused(int $method): void
    {
        $content = str_repeat('Tere, allkiri! ', 20);
        $data = $method === ZipEntry::METHOD_STORE ? $content : (string) gzdeflate($content, 9);
        $archive = static fn(int $crc): string => (new ZipWriter())
            ->addEntry(new ZipEntry('leping.txt', $method, 0, $crc, \strlen($data), \strlen($content), 0, 0x21, $data))
            ->build();

        self::assertSame($content, (new AsicReader())->read($archive(crc32($content)))->dataFiles[0]->content, 'the right CRC reads');

        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage('Entry "leping.txt" is corrupt');

        (new AsicReader())->read($archive(crc32($content) ^ 1));
    }

    /**
     * A streaming reader walks the local headers and never sees the central
     * directory. Each of these makes it read the entry differently.
     *
     * @return iterable<string, array{int, string, string}>
     */
    public static function localHeaderDisagreements(): iterable
    {
        // Offsets into the first local header: flags at 6, method at 8, CRC-32
        // at 14, sizes at 18 and 22.
        yield 'deflated, says the local header' => [8, pack('v', ZipEntry::METHOD_DEFLATE), 'a different compression method in its local header'];
        yield 'encrypted, says the local header' => [6, pack('v', 0x01), 'different flags in its local header'];
        yield 'another CRC-32' => [14, pack('V', 0x12345678), 'a different CRC-32 in its local header'];
        yield 'a shorter entry' => [18, pack('V', 3), 'a different compressed size in its local header'];
        yield 'a longer entry' => [22, pack('V', 999), 'a different size in its local header'];
    }

    #[DataProvider('localHeaderDisagreements')]
    public function testALocalHeaderThatDisagreesWithTheDirectoryIsRefused(int $offset, string $bytes, string $message): void
    {
        $sound = (new ZipWriter())->addStored('leping.txt', 'the document that was checked')->build();
        self::assertSame('leping.txt', (new AsicReader())->read($sound)->dataFiles[0]->name);

        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage('Entry "leping.txt" has ' . $message);

        (new AsicReader())->read(substr_replace($sound, $bytes, $offset, \strlen($bytes)));
    }

    /**
     * Java's writer, which digidoc4j uses, leaves the local header's CRC and
     * sizes at zero and writes them in a descriptor after the data. Every
     * container from digidoc4j is shaped so; the descriptor must agree too.
     */
    public function testADataDescriptorThatDisagreesWithTheDirectoryIsRefused(): void
    {
        $container = (string) file_get_contents(__DIR__ . '/../../fixtures/containers/valid-asice.asice');
        self::assertCount(1, (new AsicReader())->read($container)->dataFiles, 'the shape reads');
        $descriptor = strpos($container, "PK\x07\x08");
        self::assertIsInt($descriptor);

        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessageMatches('/has a different CRC-32 in its data descriptor/');

        (new AsicReader())->read(substr_replace($container, pack('V', 0x12345678), $descriptor + 4, 4));
    }

    public function testEntriesThatShareBytesAreRefused(): void
    {
        // The second entry's local record, carried inside the first entry's data.
        $inner = (new ZipWriter())->addStored('second.txt', 'shown by one reader')->build();
        $innerRecord = substr($inner, 0, (int) strpos($inner, "PK\x01\x02"));
        $archive = (new ZipWriter())->addStored('first.txt', $innerRecord)->addStored('second.txt', 'shown by one reader')->build();
        // Point the directory's second entry at the copy inside the first.
        $copyAt = strpos($archive, $innerRecord);
        $secondCentral = strrpos($archive, "PK\x01\x02");
        self::assertIsInt($copyAt);
        self::assertIsInt($secondCentral);

        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage('Entries "first.txt" and "second.txt" share bytes');

        (new AsicReader())->read(substr_replace($archive, pack('V', $copyAt), $secondCentral + 42, 4));
    }

    /**
     * @return iterable<string, array{\Closure(string): string, string}>
     */
    public static function endRecordDisagreements(): iterable
    {
        yield 'bytes after the end record' => [static fn(string $zip): string => $zip . 'trailing', 'does not end the archive'];
        yield 'an end record planted in the comment' => [
            // The real record now claims a comment that holds a second record,
            // which a reader searching from the end finds first. That one is
            // last in the file, but the directory does not end where it sits.
            static fn(string $zip): string => substr_replace($zip, pack('v', 22), -2) . substr($zip, -22),
            'does not end where',
        ];
        // The one entry's directory record is 46 bytes and its name.
        yield 'a directory larger than it is' => [static fn(string $zip): string => substr_replace($zip, pack('V', 46 + \strlen('leping.txt') + 1), -10, 4), 'does not end where'];
        yield 'two counts of the entries' => [static fn(string $zip): string => substr_replace($zip, pack('v', 2), -14, 2), 'counts the entries two ways'];
    }

    /**
     * @param \Closure(string): string $damage
     */
    #[DataProvider('endRecordDisagreements')]
    public function testAnEndRecordThatDoesNotDescribeTheArchiveIsRefused(\Closure $damage, string $message): void
    {
        $sound = (new ZipWriter())->addStored('leping.txt', 'content')->build();

        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage($message);

        (new AsicReader())->read($damage($sound));
    }

    /**
     * The central directory lists the signed file in each of these. A reader
     * that streams the archive returns the hidden one, first or as well.
     *
     * @return iterable<string, array{string, string}>
     */
    public static function bytesOfNoEntry(): iterable
    {
        $signed = RawZip::stored('leping.txt', 'the document that was checked');
        $second = RawZip::stored('lisa.txt', 'another one');
        $hidden = RawZip::localRecord(RawZip::stored('leping.txt', 'a document shown instead'));

        yield 'an entry before the first' => [RawZip::of($hidden, $signed, $second), 'data before entry "leping.txt"'];
        yield 'an entry between two' => [RawZip::of($signed, $hidden, $second), 'data before entry "lisa.txt"'];
        yield 'an entry after the last' => [RawZip::of($signed, $second, $hidden), 'data before its central directory'];
        yield 'a single byte' => [RawZip::of($signed, "\0", $second), 'data before entry "lisa.txt"'];
        yield 'nothing but bytes' => [RawZip::of($hidden), 'data before its central directory'];
    }

    #[DataProvider('bytesOfNoEntry')]
    public function testBytesThatBelongToNoEntryAreRefused(string $archive, string $message): void
    {
        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage($message);

        (new AsicReader())->read($archive);
    }

    /**
     * Deflate marks its own end, and a streaming reader goes by that.
     *
     * @return iterable<string, array{ZipEntry}>
     */
    public static function dataBehindAStream(): iterable
    {
        $hidden = RawZip::localRecord(RawZip::stored('leping.txt', 'a document shown instead'));
        $flag = ZipEntry::FLAG_DATA_DESCRIPTOR;

        yield 'in a data file' => [RawZip::deflated('leping.txt', 'content', $hidden)];
        yield 'in one that streams' => [RawZip::deflated('leping.txt', 'content', $hidden, $flag)];
        // The decompressor is fed 4 KB at a time and must not start again on the next piece.
        yield 'longer than one piece' => [RawZip::deflated('leping.txt', 'content', str_repeat($hidden, 100))];
        yield 'a second stream' => [RawZip::deflated('leping.txt', 'content', str_repeat("\0", 4096) . gzdeflate('more'))];
        // Neither of these is a data file, so nothing else would read them.
        yield 'in a stray META-INF entry' => [RawZip::deflated('META-INF/note.txt', 'content', $hidden, $flag)];
        yield 'in an empty folder' => [RawZip::deflated('folder/', '', $hidden, $flag)];
    }

    #[DataProvider('dataBehindAStream')]
    public function testDataBehindTheEndOfACompressedStreamIsRefused(ZipEntry $entry): void
    {
        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage(\sprintf('Entry "%s" holds data after its compressed content ends', $entry->name));

        (new AsicReader())->read(RawZip::of($entry));
    }

    public function testACompressedStreamThatStopsTooEarlyIsRefused(): void
    {
        $whole = RawZip::deflated('leping.txt', str_repeat('Tere, allkiri! ', 20));
        $cut = substr($whole->compressedData, 0, -2);

        $this->expectException(UnsupportedZipException::class);
        $this->expectExceptionMessage('Entry "leping.txt" could not be decompressed: its data stops too early');

        (new AsicReader())->read(RawZip::of(new ZipEntry('leping.txt', ZipEntry::METHOD_DEFLATE, 0, $whole->crc32, \strlen($cut), $whole->uncompressedSize, 0, 0x21, $cut)));
    }

    public function testASizeThatIsNotTheContentsIsRefused(): void
    {
        $sound = RawZip::deflated('leping.txt', 'content');

        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage('Entry "leping.txt" is corrupt: it holds 7 bytes and the archive says 6');

        (new AsicReader())->read(RawZip::of(new ZipEntry('leping.txt', ZipEntry::METHOD_DEFLATE, 0, $sound->crc32, $sound->compressedSize, 6, 0, 0x21, $sound->compressedData)));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function extraFields(): iterable
    {
        yield 'a second name' => [RawZip::unicodePath('leping.txt', 'arve.txt'), 'Entry "leping.txt" is given a second name'];
        yield 'a second name behind a harmless field' => [pack('vvC', 0x5455, 1, 0) . RawZip::unicodePath('leping.txt', 'arve.txt'), 'Entry "leping.txt" is given a second name'];
        yield 'ZIP64 sizes' => [pack('vvPP', 0x0001, 16, 7, 7), 'Entry "leping.txt" has a ZIP64 field'];
        yield 'a field longer than the room for it' => [pack('vv', 0x5455, 9) . 'short', 'Malformed extra field of "leping.txt"'];
        yield 'less than a field' => ['abc', 'Malformed extra field of "leping.txt"'];
    }

    #[DataProvider('extraFields')]
    public function testAnExtraFieldThatChangesTheEntryIsRefusedInEitherHeader(string $extra, string $message): void
    {
        foreach ([[$extra, ''], ['', $extra]] as [$local, $central]) {
            try {
                (new AsicReader())->read(RawZip::of(RawZip::stored('leping.txt', 'content', 0, $local, $central)));
                self::fail('read in spite of the field in the ' . ($local === '' ? 'central directory' : 'local header'));
            } catch (InvalidContainerException $e) {
                self::assertStringContainsString($message, $e->getMessage());
            }
        }
    }

    /**
     * @return iterable<string, array{ZipEntry, string}>
     */
    public static function entriesReadersDisagreeOn(): iterable
    {
        yield 'stored, with its size after it' => [RawZip::stored('leping.txt', 'content', ZipEntry::FLAG_DATA_DESCRIPTOR), 'is stored and leaves its size to a data descriptor'];
        yield 'stored, in two sizes' => [new ZipEntry('leping.txt', ZipEntry::METHOD_STORE, 0, crc32('content'), 7, 8, 0, 0x21, 'content'), 'is stored and has two different sizes'];
        yield 'a folder with content' => [RawZip::stored('folder/', 'content nobody reports'), 'Entry "folder/" is a folder and holds content'];
        yield 'strongly encrypted' => [RawZip::stored('leping.txt', 'content', 0x0040), 'flags allkiri does not support: 0x0040'];
        yield 'with its local header masked' => [RawZip::stored('leping.txt', 'content', 0x2000), 'flags allkiri does not support: 0x2000'];
        yield 'a name that is not text' => [RawZip::stored("t\xF5st.txt", 'content'), 'The name of entry 0 is not valid UTF-8'];
        yield 'one that claims to be' => [RawZip::stored("t\xF5st.txt", 'content', ZipEntry::FLAG_UTF8_NAME), 'The name of entry 0 is not valid UTF-8'];
    }

    #[DataProvider('entriesReadersDisagreeOn')]
    public function testAnEntryReadersDisagreeOnIsRefused(ZipEntry $entry, string $message): void
    {
        $this->expectException(InvalidContainerException::class);
        $this->expectExceptionMessage($message);

        (new AsicReader())->read(RawZip::of($entry));
    }

    public function testAnEntryOnAnotherDiskIsRefused(): void
    {
        $archive = RawZip::of(RawZip::stored('leping.txt', 'content'));
        $directory = strpos($archive, "PK\x01\x02");
        self::assertIsInt($directory);

        $this->expectException(UnsupportedZipException::class);
        $this->expectExceptionMessage('Multi-disk archives are not supported');

        (new AsicReader())->read(substr_replace($archive, pack('v', 1), $directory + 34, 2));
    }

    public function testWhatOtherWritersAddWithoutChangingAnythingIsRead(): void
    {
        // A modification time, the deflate options, an empty folder either way.
        $time = pack('vvCV', 0x5455, 5, 1, 1767225600);
        $container = (new AsicReader())->read(RawZip::of(
            RawZip::stored('folder/', ''),
            RawZip::deflated('other/', ''),
            RawZip::stored('leping.txt', 'content', ZipEntry::FLAG_UTF8_NAME, $time, $time),
            RawZip::deflated('lisa.txt', 'more content', '', ZipEntry::FLAG_DATA_DESCRIPTOR | 0x0006),
        ));

        self::assertSame(['leping.txt' => 'content', 'lisa.txt' => 'more content'], array_column($container->dataFiles, 'content', 'name'));
    }

    public function testTheWriterWillNotMakeTwoEntriesWithOneName(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('already holds an entry named "leping.pdf"');

        (new ZipWriter())->addStored('leping.pdf', 'one')->addStored('leping.pdf', 'two')->build();
    }
}
