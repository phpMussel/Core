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
 * This file: LHA (LZH) handler (last modified: 2026.12.06).
 */

namespace phpMussel\Core;

/**
 * Reads LHA archives (".lzh", ".lha"), without needing any extension or external
 * program.
 *
 * Supported: Header levels 0, 1, 2 and 3; and the "-lh0-" and "-lz4-" (stored),
 * and "-lh4-", "-lh5-", "-lh6-" and "-lh7-" (see LhDecoder) methods, which are
 * the ones which nearly all archives use.
 *
 * Not supported (the archive is still read, but entries which use these can't be
 * exposed, which is reported through the "Truncated" property): The older
 * methods ("-lh1-", "-lh2-", "-lh3-", "-lzs-" and "-lz5-"); and archives which
 * are inside self-extracting executables.
 *
 * Anything which the archive declares is treated as untrustworthy: sizes are
 * never used to allocate anything, decoding is limited by the total and per-entry
 * size limits (and by a time budget), and anything which doesn't make sense
 * stops the reading of the archive without throwing.
 *
 * @link https://en.wikipedia.org/wiki/LHA_(file_format)
 */
class LhaHandler extends ArchiveHandler
{
    /** The default maximum size of any one exposed entry. */
    public const DEFAULT_MAX_ENTRY_SIZE = 33554432;

    /** The default maximum combined size of all exposed entries. */
    public const DEFAULT_MAX_TOTAL_SIZE = 134217728;

    /** What to use as the time budget (in seconds) when PHP doesn't limit execution time. */
    private const DEFAULT_TIME_BUDGET = 30.0;

    /** The most entries which will be exposed. */
    private const MAX_ENTRIES = 20000;

    /** The most extended headers which will be followed for any one entry. */
    private const MAX_EXTENDED_HEADERS = 1024;

    /** @var array The entries to expose (each with Name, Method, Offset, Packed and Size). */
    private $Entries = [];

    /** @var int The entry pointer. */
    private $Cursor = -1;

    /** @var array|null The entry which was last decoded (its index, and its content). */
    private $Decoded = null;

    /** @var string The archive. */
    private $D = '';

    /** @var int The maximum size of any one exposed entry. */
    private $MaxEntrySize = self::DEFAULT_MAX_ENTRY_SIZE;

    /** @var int The maximum combined size of all exposed entries. */
    private $MaxTotalSize = self::DEFAULT_MAX_TOTAL_SIZE;

    /** @var float How much time (in seconds) is left for decoding. */
    private $TimeLeft = 0.0;

    /** @var int Running total of exposed bytes. */
    private $Total = 0;

    /**
     * Works out whether data looks like an LHA archive (the first header).
     *
     * @param string $Data The data.
     * @return bool
     */
    public static function mightBe(string $Data): bool
    {
        return (
            \strlen($Data) >= 22 &&
            \preg_match('~^-l[hz][\dds]-$~', \substr($Data, 2, 5)) === 1 &&
            \ord(\substr($Data, 20, 1)) <= 3 &&
            \ord(\substr($Data, 0, 1)) > 0
        );
    }

    /**
     * Construct the object.
     *
     * @param string $Data The content of the archive.
     * @param int $MaxEntrySize Maximum size (in bytes) of any one exposed entry (zero or less for the default).
     * @param int $MaxTotalSize Maximum combined size (in bytes) of all exposed entries (zero or less for the default).
     * @param float $TimeBudget The most time (in seconds) to spend decoding (zero or less to base it on PHP's execution time limit).
     */
    public function __construct(string $Data, int $MaxEntrySize = 0, int $MaxTotalSize = 0, float $TimeBudget = 0.0)
    {
        if ($MaxEntrySize > 0) {
            $this->MaxEntrySize = $MaxEntrySize;
        }
        if ($MaxTotalSize > 0) {
            $this->MaxTotalSize = $MaxTotalSize;
        }
        if (!self::mightBe($Data)) {
            $this->ErrorState = 2;
            return;
        }
        $this->D = $Data;
        $this->ErrorState = 0;
        if ($TimeBudget <= 0.0) {
            $Max = (float)\ini_get('max_execution_time');
            $TimeBudget = $Max > 0.0 ? $Max / 3 : self::DEFAULT_TIME_BUDGET;
        }
        $this->TimeLeft = $TimeBudget;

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
        $Content = $this->content();
        return $Bytes > -1 ? \substr($Content, 0, $Bytes) : $Content;
    }

    /**
     * Return the compressed size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryCompressedSize(): int
    {
        return $this->Entries[$this->Cursor]['Packed'] ?? 0;
    }

    /**
     * Return the actual size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryActualSize(): int
    {
        return isset($this->Entries[$this->Cursor]) ? \strlen($this->content()) : 0;
    }

    /**
     * Return whether the entry at the current entry pointer is a directory.
     *
     * @return false Only files are exposed.
     */
    public function EntryIsDirectory(): bool
    {
        return false;
    }

    /**
     * Return whether the entry at the current entry pointer is encrypted.
     *
     * @return false LHA doesn't use encryption.
     */
    public function EntryIsEncrypted(): bool
    {
        return false;
    }

    /**
     * Return the reported internal CRC hash for the entry, if it exists.
     *
     * @return string Empty (LHA uses a 16-bit CRC, which isn't checked).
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
     * Decodes the current entry (once).
     *
     * @return string
     */
    private function content(): string
    {
        if ($this->Decoded !== null && $this->Decoded[0] === $this->Cursor) {
            return $this->Decoded[1];
        }
        $E = $this->Entries[$this->Cursor];
        $Window = LhDecoder::windowBits($E['Method']);
        if ($Window === 0) {
            /** Stored. */
            $Out = \substr($this->D, $E['Offset'], \min($E['Packed'], $E['Length']));
        } else {
            $Started = \microtime(true);
            $Decoder = new LhDecoder($E['Length'], $Started + $this->TimeLeft);
            $Out = $this->TimeLeft > 0.0 ? $Decoder->decode(\substr($this->D, $E['Offset'], $E['Packed']), $E['Size'], $Window) : '';
            $this->TimeLeft = \max(0.0, $this->TimeLeft - (\microtime(true) - $Started));
            if ($Decoder->Truncated || $Decoder->Corrupt || $this->TimeLeft <= 0.0 && \strlen($Out) < $E['Length']) {
                $this->Truncated = true;
            }
        }
        $this->Decoded = [$this->Cursor, $Out];
        return $Out;
    }

    /**
     * Walks the headers.
     *
     * @return void
     */
    private function parse(): void
    {
        $D = $this->D;
        $Len = \strlen($D);
        $P = 0;
        while ($P + 21 <= $Len && \ord($D[$P]) !== 0) {
            $Header = $this->header($P);
            if ($Header === null) {
                $this->Truncated = true;
                return;
            }
            $Next = $Header['Offset'] + $Header['Packed'];
            $P = $Next;
            if ($Header['Method'] === 'lhd') {
                continue;
            }
            if (!\in_array($Header['Method'], ['lh0', 'lz4', 'lh4', 'lh5', 'lh6', 'lh7'], true)) {
                /** An older method (or something which isn't one). */
                $this->Truncated = true;
                continue;
            }
            if (\count($this->Entries) >= self::MAX_ENTRIES) {
                $this->Truncated = true;
                return;
            }
            $Length = \min($Header['Size'], $this->MaxEntrySize);
            if ($Header['Method'] === 'lh0' || $Header['Method'] === 'lz4') {
                $Length = \min($Length, $Header['Packed'], $Len - $Header['Offset']);
            }
            if ($Length < $Header['Size']) {
                $this->Truncated = true;
            }
            if ($this->Total + $Length > $this->MaxTotalSize) {
                $this->Truncated = true;
                return;
            }
            $this->Total += $Length;
            $Header['Length'] = $Length;
            $this->Entries[] = $Header;
        }
        if ($P < $Len && \ord($D[$P]) !== 0) {
            /** A header which was cut off. */
            $this->Truncated = true;
        }
    }

    /**
     * Reads the header at a position.
     *
     * @param int $P Where it is.
     * @return array|null Its Name, Method, Offset (of the data), Packed (size) and Size (when unpacked), or null if it doesn't make sense.
     */
    private function header(int $P): ?array
    {
        $D = $this->D;
        $Len = \strlen($D);
        if (\preg_match('~^-l([hz][\dds])-$~', \substr($D, $P + 2, 5), $Match) !== 1) {
            return null;
        }
        $Method = $Match[1] === 'hd' ? 'lhd' : 'l' . $Match[1];
        $Level = \ord($D[$P + 20]);
        $Packed = self::u32($D, $P + 7);
        $Size = self::u32($D, $P + 11);
        $Name = '';
        $Dir = '';
        $Offset = 0;
        if ($Level === 0 || $Level === 1) {
            $Total = \ord($D[$P]) + 2;
            $NameLen = \ord($D[$P + 21]);
            if ($Total < 24 + $NameLen || $P + $Total > $Len) {
                return null;
            }

            /** The checksum covers everything but the first two bytes. */
            $Sum = 0;
            for ($I = $P + 2, $End = $P + $Total; $I < $End; $I++) {
                $Sum += \ord($D[$I]);
            }
            if (($Sum & 255) !== \ord($D[$P + 1])) {
                return null;
            }
            $Name = \substr($D, $P + 22, $NameLen);
            $Offset = $P + $Total;
            if ($Level === 1) {
                /** Extended headers (and what's said to be the size of the data includes them). */
                $Extended = $this->extended($Offset, self::u16($D, $P + $Total - 2), 2, $Name, $Dir);
                if ($Extended === null || $Extended > $Packed) {
                    return null;
                }
                $Offset += $Extended;
                $Packed -= $Extended;
            }
        } elseif ($Level === 2) {
            $Total = self::u16($D, $P);
            if ($Total < 26 || $P + $Total > $Len) {
                return null;
            }
            if ($this->extended($P + 26, self::u16($D, $P + 24), 2, $Name, $Dir) === null) {
                return null;
            }
            $Offset = $P + $Total;
        } else {
            $Total = self::u32($D, $P + 24);
            if (self::u16($D, $P) !== 4 || $Total < 32 || $P + $Total > $Len) {
                return null;
            }
            if ($this->extended($P + 32, self::u32($D, $P + 28), 4, $Name, $Dir) === null) {
                return null;
            }
            $Offset = $P + $Total;
        }
        if ($Offset > $Len) {
            return null;
        }
        $Name = \str_replace(['\\', "\xFF"], '/', $Dir) . \str_replace(['\\', "\xFF"], '/', $Name);
        $Name = \preg_replace('~[\x00-\x1F]~', '', $Name);
        return [
            'Name' => $Name,
            'Method' => $Method,
            'Offset' => $Offset,
            'Packed' => \min($Packed, \max(0, $Len - $Offset)),
            'Size' => $Size
        ];
    }

    /**
     * Walks the extended headers, which can hold the name of the file, and the name of the directory it's in.
     *
     * @param int $P Where the first one begins.
     * @param int $Next How large the first one is (zero when there aren't any).
     * @param int $Width How many bytes sizes take (2 for header levels 1 and 2; 4 for level 3).
     * @param string $Name The name of the file (updated when there's one in the headers).
     * @param string $Dir The name of the directory (updated).
     * @return int|null How many bytes the extended headers take up, or null if they don't make sense.
     */
    private function extended(int $P, int $Next, int $Width, string &$Name, string &$Dir): ?int
    {
        $Taken = 0;
        $Len = \strlen($this->D);
        for ($Count = 0; $Next > 0; $Count++) {
            if ($Count >= self::MAX_EXTENDED_HEADERS || $Next < $Width + 1 || $P + $Next > $Len) {
                return null;
            }
            $Type = \ord($this->D[$P]);
            $Data = \substr($this->D, $P + 1, $Next - $Width - 1);
            if ($Type === 1) {
                $Name = $Data;
            } elseif ($Type === 2) {
                $Dir = $Data;
            }
            $Taken += $Next;
            $Following = $Width === 2 ? self::u16($this->D, $P + $Next - 2) : self::u32($this->D, $P + $Next - 4);
            $P += $Next;
            $Next = $Following;
        }
        return $Taken;
    }

    /**
     * Reads a little-endian unsigned 16-bit integer.
     *
     * @param string $Data The data to read from.
     * @param int $Offset Where to read it from.
     * @return int
     */
    private static function u16(string $Data, int $Offset): int
    {
        return \unpack('v', \substr($Data, $Offset, 2) . "\0\0")[1];
    }

    /**
     * Reads a little-endian unsigned 32-bit integer.
     *
     * @param string $Data The data to read from.
     * @param int $Offset Where to read it from.
     * @return int
     */
    private static function u32(string $Data, int $Offset): int
    {
        return \unpack('V', \substr($Data, $Offset, 4) . "\0\0\0\0")[1];
    }
}
