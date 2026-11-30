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
 * This file: Ar handler (last modified: 2026.11.30).
 */

namespace phpMussel\Core;

/**
 * Handles "ar" archives, which includes Debian packages (".deb", which is an
 * ar archive containing "debian-binary", "control.tar.*" and "data.tar.*"),
 * and static libraries (".a"). Both the GNU and the BSD flavours of long file
 * names are supported. Symbol tables are skipped. Thin archives (which only
 * refer to files outside of themselves) aren't supported.
 *
 * Nothing is stored compressed in an ar archive, so entries are exposed as
 * they are. Compressed members of a Debian package (such as "data.tar.xz")
 * are decompressed by the scanner in the usual way when it scans the entry.
 *
 * @link https://en.wikipedia.org/wiki/Ar_(Unix)
 */
class ArHandler extends ArchiveHandler
{
    /** The magic number identifying an ar archive. */
    public const SIGNATURE = "!<arch>\n";

    /** The maximum number of entries that will be exposed. */
    private const MAX_ENTRIES = 20000;

    /** The default maximum size of any one exposed entry. */
    public const DEFAULT_MAX_ENTRY_SIZE = 33554432;

    /** The default maximum combined size of all exposed entries. */
    public const DEFAULT_MAX_TOTAL_SIZE = 134217728;

    /** @var array The entries to expose (each with Name, Offset and Length). */
    private $Entries = [];

    /** @var int The entry pointer. */
    private $Cursor = -1;

    /** @var string The archive. */
    private $D = '';

    /** @var int The maximum size of any one exposed entry. */
    private $MaxEntrySize = self::DEFAULT_MAX_ENTRY_SIZE;

    /** @var int The maximum combined size of all exposed entries. */
    private $MaxTotalSize = self::DEFAULT_MAX_TOTAL_SIZE;

    /**
     * Construct the object.
     *
     * @param string $Data The content of the archive.
     * @param int $MaxEntrySize Maximum size (in bytes) of any one exposed entry (zero or less for the default).
     * @param int $MaxTotalSize Maximum combined size (in bytes) of all exposed entries (zero or less for the default).
     */
    public function __construct(string $Data, int $MaxEntrySize = 0, int $MaxTotalSize = 0)
    {
        if ($MaxEntrySize > 0) {
            $this->MaxEntrySize = $MaxEntrySize;
        }
        if ($MaxTotalSize > 0) {
            $this->MaxTotalSize = $MaxTotalSize;
        }
        if (\substr($Data, 0, 8) !== self::SIGNATURE) {
            $this->ErrorState = 2;
            return;
        }
        $this->D = $Data;
        $this->ErrorState = 0;

        /** Don't let exposing content exhaust PHP's memory (scanning an entry needs several times as much as the entry itself). */
        $Headroom = self::memoryHeadroom($this->MaxTotalSize * 4);
        $this->MaxTotalSize = (int)\min($this->MaxTotalSize, \max(1048576, \intdiv($Headroom, 4)));
        $this->MaxEntrySize = (int)\min($this->MaxEntrySize, \max(1048576, \intdiv($Headroom, 8)), $this->MaxTotalSize);
        $this->parse();
    }

    /**
     * Return the content of the entry at the current entry pointer.
     *
     * @param int $Bytes Optional number of bytes to read.
     * @return string The entry's content.
     */
    public function EntryRead(int $Bytes = -1): string
    {
        if (!isset($this->Entries[$this->Cursor])) {
            return '';
        }
        $E = $this->Entries[$this->Cursor];
        return \substr($this->D, $E['Offset'], $Bytes > -1 ? \min($Bytes, $E['Length']) : $E['Length']);
    }

    /**
     * Return the compressed size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryCompressedSize(): int
    {
        return $this->Entries[$this->Cursor]['Length'] ?? 0;
    }

    /**
     * Return the actual size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryActualSize(): int
    {
        return $this->Entries[$this->Cursor]['Length'] ?? 0;
    }

    /**
     * Return whether the entry at the current entry pointer is a directory.
     *
     * @return false Ar archives have no directories.
     */
    public function EntryIsDirectory(): bool
    {
        return false;
    }

    /**
     * Return whether the entry at the current entry pointer is encrypted.
     *
     * @return false Ar archives don't use encryption.
     */
    public function EntryIsEncrypted(): bool
    {
        return false;
    }

    /**
     * Return the reported internal CRC hash for the entry, if it exists.
     *
     * @return string Empty because ar archives don't provide CRCs.
     */
    public function EntryCRC(): string
    {
        return '';
    }

    /**
     * Return the name of the entry at the current entry pointer.
     *
     * @return string
     */
    public function EntryName(): string
    {
        return $this->Entries[$this->Cursor]['Name'] ?? '';
    }

    /**
     * Move the entry pointer ahead.
     *
     * @return bool False if there aren't any more entries.
     */
    public function EntryNext(): bool
    {
        $this->Cursor++;
        return isset($this->Entries[$this->Cursor]);
    }

    /**
     * Walk the member headers.
     *
     * @return void
     */
    private function parse(): void
    {
        $Len = \strlen($this->D);
        $Pos = 8;
        $Total = 0;
        $Names = '';
        while ($Pos + 60 <= $Len) {
            /** Each header ends with a fixed two-byte marker. If it isn't there, we've lost our place. */
            if (\substr($this->D, $Pos + 58, 2) !== "`\n") {
                $this->Truncated = true;
                return;
            }
            $Name = \rtrim(\substr($this->D, $Pos, 16), ' ');
            $SizeText = \rtrim(\substr($this->D, $Pos + 48, 10), ' ');
            if ($SizeText === '' || !\ctype_digit($SizeText)) {
                $this->Truncated = true;
                return;
            }
            $Size = (int)$SizeText;
            $Start = $Pos + 60;
            $Available = \min($Size, $Len - $Start);
            $Pos = $Start + $Size + ($Size & 1);

            /** GNU: The table of long names. */
            if ($Name === '//') {
                $Names = \substr($this->D, $Start, $Available);
                continue;
            }

            /** Symbol tables (GNU and BSD). */
            if ($Name === '/' || $Name === '/SYM64/' || \strpos($Name, '__.SYMDEF') === 0) {
                continue;
            }

            /** BSD: The name is stored in front of the data. */
            if (\preg_match('~^#1/(\d{1,5})$~', $Name, $Match)) {
                $NameLen = \min((int)$Match[1], $Available);
                $Name = \rtrim(\substr($this->D, $Start, $NameLen), "\0");
                $Start += $NameLen;
                $Available -= $NameLen;
            } elseif (\preg_match('~^/(\d{1,10})$~', $Name, $Match)) {
                /** GNU: The name is in the table of long names. */
                $Name = \substr($Names, (int)$Match[1], 512);
                $End = \strcspn($Name, "\n");
                $Name = \substr($Name, 0, $End);
                $Name = \rtrim($Name, '/');
            } else {
                $Name = \rtrim($Name, '/');
            }
            $Name = \preg_replace('~[\x00-\x1F]~', '', $Name);

            if ($Available <= 0) {
                continue;
            }
            $Length = $Available;
            if ($Length > $this->MaxEntrySize) {
                $Length = $this->MaxEntrySize;
                $this->Truncated = true;
            }
            if (\count($this->Entries) >= self::MAX_ENTRIES || $Total + $Length > $this->MaxTotalSize) {
                $this->Truncated = true;
                return;
            }
            $Total += $Length;
            $this->Entries[] = ['Name' => $Name, 'Offset' => $Start, 'Length' => $Length];
        }
    }
}
