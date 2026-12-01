<?php
/**
 * This file is a part of the phpMussel\Core package.
 * Homepage: https://phpmussel.github.io/
 *
 * PHPMUSSEL COPYRIGHT 2013 AND BEYOND BY THE PHPMUSSEL TEAM.
 *
 * License: GNU/GPLv2
 * @see LICENSE.txt
 *
 * This file: Zip handler (last modified: 2026.12.01).
 */

namespace phpMussel\Core;

class ZipHandler extends ArchiveHandler
{
    /**
     * @var \ZipArchive The zip object.
     */
    private $ZipObject;

    /**
     * @var int The number of files in the archive.
     */
    private $NumFiles = 0;

    /**
     * @var int The current entry index.
     */
    private $Index = -1;

    /**
     * @var array The current entry's attributes.
     */
    private $StatIndex = [];

    /**
     * @var int The maximum size (in bytes) of any one exposed entry.
     */
    private $MaxEntrySize = 33554432;

    /**
     * @var int The maximum combined size (in bytes) of all exposed entries.
     */
    private $MaxTotalSize = 134217728;

    /**
     * @var int The combined size of the entries exposed so far.
     */
    private $Exposed = 0;

    /**
     * @var int How many bytes of the current entry are exposed.
     */
    private $Allowed = 0;

    /**
     * Construct the zip archive object.
     *
     * @param string $Pointer Path to the zip file.
     * @param int $MaxEntrySize Maximum size (in bytes) of any one exposed entry (zero or less for the default).
     * @param int $MaxTotalSize Maximum combined size (in bytes) of all exposed entries (zero or less for the default).
     * @return void
     */
    public function __construct($Pointer, int $MaxEntrySize = 0, int $MaxTotalSize = 0)
    {
        if ($MaxEntrySize > 0) {
            $this->MaxEntrySize = $MaxEntrySize;
        }
        if ($MaxTotalSize > 0) {
            $this->MaxTotalSize = $MaxTotalSize;
        }

        /** Don't let exposing content exhaust PHP's memory (scanning an entry needs several times as much as the entry itself). */
        $Headroom = self::memoryHeadroom($this->MaxTotalSize * 4);
        $this->MaxTotalSize = (int)\min($this->MaxTotalSize, \max(1048576, \intdiv($Headroom, 4)));
        $this->MaxEntrySize = (int)\min($this->MaxEntrySize, \max(1048576, \intdiv($Headroom, 8)), $this->MaxTotalSize);

        /** Zip class requirements guard. */
        if (!\class_exists('\ZipArchive')) {
            $this->ErrorState = 1;
            return;
        }

        /** Bad pointer guard. */
        if (!\is_readable($Pointer)) {
            $this->ErrorState = 2;
            return;
        }

        $this->ZipObject = new \ZipArchive();
        if ($this->ZipObject->open($Pointer) !== true) {
            $this->ErrorState = 2;
            return;
        }
        $this->ErrorState = \is_object($this->ZipObject) ? 0 : 2;
        $this->NumFiles = $this->ZipObject->numFiles;
    }

    /**
     * Destruct the Zip archive object.
     *
     * @return void
     */
    public function __destruct()
    {
        if (\is_object($this->ZipObject) && $this->ErrorState === 0) {
            $this->ZipObject->close();
        }
    }

    /**
     * Return the actual entry in the archive at the current entry pointer.
     *
     * @param int $Bytes Optionally, how many bytes to read from the entry.
     * @return string The entry's content, or an empty string if not available.
     */
    public function EntryRead(int $Bytes = -1): string
    {
        $Actual = $this->EntryActualSize();
        if ($Bytes < 0 || $Bytes > $Actual) {
            $Bytes = $Actual;
        }
        if ($Bytes < 1) {
            return '';
        }
        $Out = $this->ZipObject->getFromIndex($this->Index, $Bytes);
        return \is_string($Out) ? $Out : '';
    }

    /**
     * Return the compressed size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryCompressedSize(): int
    {
        return (int)($this->StatIndex['comp_size'] ?? 0);
    }

    /**
     * Return the actual size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryActualSize(): int
    {
        return $this->Allowed;
    }

    /**
     * Return whether the entry at the current entry pointer is a directory.
     *
     * @return bool True = Is a directory. False = Isn't a directory.
     */
    public function EntryIsDirectory(): bool
    {
        return (!(int)($this->StatIndex['size'] ?? 0) && \substr($this->EntryName(), -1) === '/');
    }

    /**
     * Return whether the entry at the current entry pointer is encrypted.
     *
     * @return bool True = Is encrypted. False = Isn't encrypted.
     */
    public function EntryIsEncrypted(): bool
    {
        return !empty($this->StatIndex['encryption_method']);
    }

    /**
     * Return the reported internal CRC hash for the entry, if it exists.
     *
     * @return string
     */
    public function EntryCRC(): string
    {
        if ($this->Allowed < (int)($this->StatIndex['size'] ?? 0)) {
            return '';
        }
        return (isset($this->StatIndex['crc']) && \is_int($this->StatIndex['crc'])) ? \dechex($this->StatIndex['crc']) : '';
    }

    /**
     * Return the name of the entry at the current entry pointer.
     *
     * @return string The name of the entry at the current entry pointer, or an
     *      empty string if there's no entry or if the entry pointer is invalid.
     */
    public function EntryName(): string
    {
        return (isset($this->StatIndex['name']) && \is_string($this->StatIndex['name'])) ? $this->StatIndex['name'] : '';
    }

    /**
     * Move the entry pointer ahead.
     *
     * @return bool False if there aren't any more entries.
     */
    public function EntryNext(): bool
    {
        $this->Index++;
        if ($this->Index < $this->NumFiles) {
            $this->StatIndex = $this->ZipObject->statIndex($this->Index);
            if (!\is_array($this->StatIndex)) {
                $this->StatIndex = [];
            }
            $Size = (int)($this->StatIndex['size'] ?? 0);
            $Remaining = $this->MaxTotalSize - $this->Exposed;
            if ($Remaining < 1 && $Size > 0) {
                $this->Truncated = true;
                $this->Index = $this->NumFiles;
                return false;
            }
            $this->Allowed = \max(0, \min($Size, $this->MaxEntrySize, $Remaining));
            if ($this->Allowed < $Size) {
                $this->Truncated = true;
            }
            $this->Exposed += $this->Allowed;
            return true;
        }
        return false;
    }
}
