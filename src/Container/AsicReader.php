<?php

declare(strict_types=1);

namespace Allkiri\Container;

use Allkiri\Container\Zip\InflationLimit;
use Allkiri\Container\Zip\ZipEntry;
use Allkiri\Container\Zip\ZipReader;

/**
 * Reads an ASiC-E container.
 *
 * Structural problems become findings rather than exceptions: a validator
 * has to explain why a container is unacceptable, which it cannot do if
 * reading it throws. Only bytes that are not a readable ZIP at all throw.
 */
final class AsicReader
{
    public const MIMETYPE_ENTRY = 'mimetype';
    public const MANIFEST_ENTRY = 'META-INF/manifest.xml';

    /**
     * @param int $compressionRatioThresholdBytes expansion below this is never questioned
     * @param int $maxCompressionRatio            beyond it, the total may not exceed the
     *                                            container's own size times this
     */
    public function __construct(
        private readonly int $compressionRatioThresholdBytes = InflationLimit::DEFAULT_THRESHOLD_BYTES,
        private readonly int $maxCompressionRatio = InflationLimit::DEFAULT_MAX_RATIO,
    ) {}

    /**
     * @throws InvalidContainerException when the bytes are not a readable ZIP
     * @throws UnsupportedZipException   when the ZIP uses a feature allkiri does not read: ZIP64, encryption,
     *                                   several disks, or compression other than store and deflate
     * @throws ZipBombException          when it would expand out of all proportion to its size
     */
    public function read(string $bytes): AsicContainer
    {
        $entries = ZipReader::read($bytes, new InflationLimit(
            \strlen($bytes),
            $this->compressionRatioThresholdBytes,
            $this->maxCompressionRatio,
        ));
        $findings = [];

        // Before anything is classified: a name an unzip tool would write
        // outside the folder it extracts to is an attack, wherever it sits.
        foreach ($entries as $entry) {
            $problem = DataFile::unsafeNameProblem($entry->name);
            if ($problem !== null) {
                throw new InvalidContainerException(\sprintf('Entry "%s" %s', addcslashes($entry->name, "\0..\37\\\""), $problem));
            }
        }

        $this->checkMimetype($entries, $findings);
        $this->checkNames($entries, $findings);

        $manifest = null;
        $signatureFiles = [];
        $contents = [];
        foreach ($entries as $entry) {
            if ($entry->isDirectory()) {
                // Empty, and read all the same: that is what shows it to be.
                $entry->content();
                continue;
            }
            $name = $entry->name;
            if ($name === self::MIMETYPE_ENTRY) {
                continue;
            }
            if ($name === self::MANIFEST_ENTRY) {
                $manifest = Manifest::parse($entry->content());
                continue;
            }
            if (self::isSignatureFileName($name)) {
                $signatureFiles[] = new SignatureFile($name, $entry->content());
                continue;
            }
            if (str_starts_with($name, 'META-INF/')) {
                $findings[] = new StructuralFinding(StructuralFinding::UNEXPECTED_META_INF_ENTRY, \sprintf('"%s" is not part of the ASiC-E format', $name), false);
                // Its content is nobody's, but an entry can hide behind it.
                $entry->content();
                continue;
            }
            $contents[$name] = $entry->content();
        }

        if ($manifest === null) {
            $findings[] = new StructuralFinding(StructuralFinding::MANIFEST_MISSING, 'The container has no META-INF/manifest.xml');
            $manifest = new Manifest([]);
        }
        // digidoc4j and libdigidocpp both refuse a manifest that gives one
        // file two media types to choose from.
        foreach ($manifest->duplicatePaths() as $path) {
            $findings[] = new StructuralFinding(StructuralFinding::MANIFEST_DUPLICATE_ENTRY, \sprintf('The manifest lists "%s" more than once', $path));
        }

        $dataFiles = [];
        foreach ($contents as $name => $content) {
            // PHP turns a name that is only a number, such as 2026, into an int array key.
            $name = (string) $name;
            $mediaType = $manifest->mediaTypeOf($name);
            if ($mediaType === null) {
                $findings[] = new StructuralFinding(StructuralFinding::FILE_MISSING_MANIFEST_ENTRY, \sprintf('"%s" is in the container but not in the manifest', $name));
            }
            $dataFiles[] = new DataFile($name, $content, $mediaType ?? MimeTypes::guess($name));
        }
        foreach ($manifest->paths() as $path) {
            if (!isset($contents[$path])) {
                $findings[] = new StructuralFinding(StructuralFinding::MANIFEST_ENTRY_MISSING_FILE, \sprintf('The manifest lists "%s", which the container does not contain', $path));
            }
        }
        if ($dataFiles === []) {
            $findings[] = new StructuralFinding(StructuralFinding::NO_DATA_FILES, 'The container has no data files');
        }
        if ($signatureFiles === []) {
            $findings[] = new StructuralFinding(StructuralFinding::NO_SIGNATURE_FILES, 'The container has no signature files');
        }

        return AsicContainer::fromParts($dataFiles, $signatureFiles, $manifest, $entries, $findings);
    }

    /**
     * @throws InvalidContainerException
     */
    public function readFile(string $path): AsicContainer
    {
        $bytes = @file_get_contents($path);
        if ($bytes === false) {
            throw new InvalidContainerException(\sprintf('Could not read "%s"', $path));
        }

        return $this->read($bytes);
    }

    /**
     * Whether an entry is one of the container's signature files.
     *
     * Anchored with \z rather than $, because PHP's $ also matches before a
     * trailing newline. "META-INF/signatures.xml\n" is a name libdigidocpp and
     * digidoc4j treat as an unexpected META-INF entry rather than a signature,
     * and a container that one validator reads as signed and another as not is
     * the thing this reader exists to refuse.
     */
    private static function isSignatureFileName(string $name): bool
    {
        return preg_match('#^META-INF/signatures\d*\.xml\z#', $name) === 1;
    }

    /**
     * A name beyond ASCII has to be marked as UTF-8 for every reader to read it
     * alike. SiVa refuses a container where one is not, and so will DigiDoc4.
     * allkiri itself wrote none of these marks up to 1.0.0, so what it signed
     * then is accepted, with a warning that says how to repair it.
     *
     * @param list<ZipEntry>          $entries
     * @param list<StructuralFinding> $findings
     */
    private function checkNames(array $entries, array &$findings): void
    {
        $unmarked = array_values(array_filter($entries, static fn(ZipEntry $entry): bool => $entry->hasUnmarkedName()));
        if ($unmarked === []) {
            return;
        }
        $others = \count($unmarked) - 1;
        $findings[] = new StructuralFinding(StructuralFinding::FILE_NAME_NOT_MARKED_UTF8, \sprintf(
            'The name "%s"%s is not marked as UTF-8 in the archive, and SiVa refuses such a container. Reading it and writing it again with allkiri adds the mark, and the signatures stay valid',
            $unmarked[0]->name,
            $others === 0 ? '' : \sprintf(' (and %d more)', $others),
        ), false);
    }

    /**
     * @param list<ZipEntry>          $entries
     * @param list<StructuralFinding> $findings
     */
    private function checkMimetype(array $entries, array &$findings): void
    {
        $index = null;
        foreach ($entries as $position => $entry) {
            if ($entry->name === self::MIMETYPE_ENTRY) {
                $index = $position;
                break;
            }
        }
        if ($index === null) {
            $findings[] = new StructuralFinding(StructuralFinding::MIMETYPE_MISSING, 'The container has no mimetype entry');

            return;
        }
        $entry = $entries[$index];
        if ($index !== 0) {
            $findings[] = new StructuralFinding(StructuralFinding::MIMETYPE_NOT_FIRST, 'The mimetype entry is not the first entry of the container');
        }
        if (!$entry->isStored()) {
            $findings[] = new StructuralFinding(StructuralFinding::MIMETYPE_COMPRESSED, 'The mimetype entry is compressed');
        }
        if ($entry->localExtra !== '' || $entry->centralExtra !== '') {
            $findings[] = new StructuralFinding(StructuralFinding::MIMETYPE_HAS_EXTRA_FIELD, 'The mimetype entry carries an extra field');
        }
        if (trim($entry->content()) !== AsicContainer::MIME_TYPE) {
            $findings[] = new StructuralFinding(StructuralFinding::MIMETYPE_WRONG_CONTENT, \sprintf('The mimetype entry says "%s" instead of "%s"', trim($entry->content()), AsicContainer::MIME_TYPE));
        }
    }
}
