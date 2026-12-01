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
 * This file: Rar handler (last modified: 2026.12.01).
 */

namespace phpMussel\Core;

class RarHandler extends ArchiveHandler
{
    /**
     * @var \RarArchive The rar object.
     */
    private $RarObject;

    /**
     * @var string A copy of the original pointer used.
     */
    private $PointerSelf;

    /**
     * @var \RarEntry|false The current rar entry.
     */
    private $RarEntry;

    /**
     * @var array|false A list of all Rar entries.
     */
    private $RarEntries;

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
     * Construct the rar archive object.
     *
     * @param string $Pointer Path to the rar file.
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

        /** Rar class requirements guard. */
        if (!\class_exists('\RarArchive') || !\class_exists('\RarEntry')) {
            $this->ErrorState = 1;
            return;
        }

        /** Bad pointer guard. */
        if (!\is_readable($Pointer)) {
            $this->ErrorState = 2;
            return;
        }

        $this->RarObject = \RarArchive::open($Pointer);
        $this->ErrorState = \is_object($this->RarObject) ? 0 : 2;
        $this->PointerSelf = $Pointer;
    }

    /**
     * Destruct the Rar archive object.
     *
     * @return void
     */
    public function __destruct()
    {
        if (\is_object($this->RarObject) && $this->ErrorState === 0) {
            $this->RarObject->close();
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
        $Output = '';
        if ($Bytes > 0 && \is_object($this->RarEntry) && ($Stream = $this->RarEntry->getStream())) {
            while (\strlen($Output) < $Bytes && !\feof($Stream)) {
                $Piece = \fread($Stream, \min(65536, $Bytes - \strlen($Output)));
                if (!\is_string($Piece) || $Piece === '') {
                    break;
                }
                $Output .= $Piece;
            }
            \fclose($Stream);
        }
        return $Output;
    }

    /**
     * Return the compressed size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryCompressedSize(): int
    {
        return \is_object($this->RarEntry) ? (int)$this->RarEntry->getPackedSize() : 0;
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
        return \is_object($this->RarEntry) ? $this->RarEntry->isDirectory() : false;
    }

    /**
     * Return whether the entry at the current entry pointer is encrypted.
     *
     * @return bool True = Is encrypted. False = Isn't encrypted.
     */
    public function EntryIsEncrypted(): bool
    {
        return \is_object($this->RarEntry) ? $this->RarEntry->isEncrypted() : false;
    }

    /**
     * Return the reported internal CRC hash for the entry, if it exists.
     *
     * @return string
     */
    public function EntryCRC(): string
    {
        if (!\is_object($this->RarEntry) || $this->Allowed < (int)$this->RarEntry->getUnpackedSize()) {
            return '';
        }
        return (string)$this->RarEntry->getCrc();
    }

    /**
     * Return the name of the entry at the current entry pointer.
     *
     * @return string The name of the entry at the current entry pointer, or an
     *      empty string if there's no entry or if the entry pointer is invalid.
     */
    public function EntryName(): string
    {
        if (\is_object($this->RarEntry)) {
            $Try = $this->RarEntry->getName();
            if (\is_string($Try)) {
                return $Try;
            }
        }
        return '';
    }

    /**
     * Move the entry pointer ahead.
     *
     * @return bool False if there aren't any more entries.
     */
    public function EntryNext(): bool
    {
        if (!\is_array($this->RarEntries)) {
            /** Entries are fetched as a list (looking them up by name would expose only the first of any entries sharing a name). */
            $this->RarEntries = $this->RarObject->getEntries();
            if (!\is_array($this->RarEntries)) {
                $this->RarEntries = [];
            }
            $this->RarEntries = \array_values($this->RarEntries);
        }
        if (!empty($this->RarEntries)) {
            $this->RarEntry = \array_shift($this->RarEntries);
            $Size = \is_object($this->RarEntry) ? (int)$this->RarEntry->getUnpackedSize() : 0;
            $Remaining = $this->MaxTotalSize - $this->Exposed;
            if ($Remaining < 1 && $Size > 0) {
                $this->Truncated = true;
                $this->RarEntries = [];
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
