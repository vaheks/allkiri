<?php

declare(strict_types=1);

namespace Allkiri\Container\Zip;

use Allkiri\Container\InvalidContainerException;
use Allkiri\Container\UnsupportedZipException;

/**
 * One entry of a ZIP archive, with the bytes exactly as they appear in the
 * file so an existing entry can be copied into a new archive untouched.
 *
 * @internal
 */
final readonly class ZipEntry
{
    public const METHOD_STORE = 0;
    public const METHOD_DEFLATE = 8;

    public const FLAG_DATA_DESCRIPTOR = 0x0008;
    public const FLAG_UTF8_NAME = 0x0800;

    public function __construct(
        public string $name,
        public int $method,
        public int $flags,
        public int $crc32,
        public int $compressedSize,
        public int $uncompressedSize,
        public int $dosTime,
        public int $dosDate,
        public string $compressedData,
        public string $localExtra = '',
        public string $centralExtra = '',
        public string $comment = '',
        public int $externalAttributes = 0,
        public int $internalAttributes = 0,
        public int $versionMadeBy = 0x0314,
        public int $versionNeeded = 20,
        /** Shared with the other entries of the same container; null means no limit. */
        public ?InflationLimit $limit = null,
    ) {}

    public function isStored(): bool
    {
        return $this->method === self::METHOD_STORE;
    }

    public function hasDataDescriptor(): bool
    {
        return ($this->flags & self::FLAG_DATA_DESCRIPTOR) !== 0;
    }

    /**
     * Whether the name goes beyond ASCII without the flag that says it is
     * UTF-8, which leaves the encoding for each reader to guess.
     */
    public function hasUnmarkedName(): bool
    {
        return ($this->flags & self::FLAG_UTF8_NAME) === 0 && !mb_check_encoding($this->name, 'ASCII');
    }

    public function isDirectory(): bool
    {
        return str_ends_with($this->name, '/');
    }

    /**
     * The entry's content, inflating it when necessary.
     *
     * @throws InvalidContainerException when the content does not match the
     *                                   size and the CRC-32 the archive records for it
     */
    public function content(): string
    {
        $content = $this->uncompressed();
        // The signature digests still cover what is signed, so this is about
        // corruption rather than forgery. But an archive that disagrees with
        // itself is not one to report on. libdigidocpp does not look, and
        // digidoc4j only does when it reads from a stream.
        if (crc32($content) !== $this->crc32) {
            throw new InvalidContainerException(\sprintf('Entry "%s" is corrupt: its content does not match its CRC-32', $this->name));
        }
        if (\strlen($content) !== $this->uncompressedSize) {
            throw new InvalidContainerException(\sprintf('Entry "%s" is corrupt: it holds %d bytes and the archive says %d', $this->name, \strlen($content), $this->uncompressedSize));
        }

        return $content;
    }

    private function uncompressed(): string
    {
        if ($this->method === self::METHOD_STORE) {
            return $this->compressedData;
        }
        if ($this->method !== self::METHOD_DEFLATE) {
            throw new UnsupportedZipException(\sprintf('Entry "%s" uses unsupported compression method %d', $this->name, $this->method));
        }

        return ($this->limit ?? InflationLimit::none())->inflate($this->name, $this->compressedData, $this->uncompressedSize);
    }
}
