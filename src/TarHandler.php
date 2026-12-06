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
 * This file: Tar handler (last modified: 2026.12.06).
 */

namespace phpMussel\Core;

/**
 * Reads tar archives (POSIX ustar, GNU tar, PAX, and the original V7 format).
 */
class TarHandler extends ArchiveHandler
{
    /**
     * @var int Seek offset of the next entry's header.
     */
    private $Offset = 0;

    /**
     * @var int The total size of the archive.
     */
    private $TotalSize = 0;

    /**
     * @var string The archive's actual content.
     */
    private $Data = '';

    /**
     * @var string The name of the current entry.
     */
    private $CurrentName = '';

    /**
     * @var int The size (in bytes) of the current entry's content (cut short if the archive is).
     */
    private $CurrentSize = 0;

    /**
     * @var int Where the current entry's content starts.
     */
    private $CurrentStart = 0;

    /**
     * @var bool Whether the current entry is a directory.
     */
    private $CurrentIsDirectory = false;

    /**
     * Construct the tar archive object.
     *
     * @param string $File The archive's content.
     * @return void
     */
    public function __construct($File)
    {
        /** Guard against the wrong type of file being used as pointer. */
        if (!\is_string($File) || \strlen($File) < 512 || !self::looksLikeTar($File)) {
            $this->ErrorState = 2;
            return;
        }

        /** Set total size. */
        $this->TotalSize = \strlen($File);

        /** Set archive data. */
        $this->Data = $File;

        /** All is good. */
        $this->ErrorState = 0;
    }

    /**
     * Whether the data starts like a tar archive: the POSIX or GNU magic, or (for
     * the original V7 format, which doesn't have any) a valid header checksum.
     *
     * @param string $Data The data to check.
     * @return bool True when it does.
     */
    public static function looksLikeTar(string $Data): bool
    {
        $Magic = \substr($Data, 257, 6);
        if ($Magic === "ustar\0" || $Magic === 'ustar ') {
            return true;
        }
        if (\strlen($Data) < 512 || \substr($Data, 0, 1) === "\0") {
            return false;
        }
        $Header = \substr($Data, 0, 512);
        $Sum = \array_sum(\unpack('C*', $Header)) - \array_sum(\unpack('C8', \substr($Header, 148, 8))) + 256;
        $Stored = \preg_replace('/[^0-7]/', '', \substr($Header, 148, 8));
        return $Stored !== '' && \octdec($Stored) === $Sum;
    }

    /**
     * Return the actual entry in the archive at the current entry pointer.
     *
     * @param int $Bytes Optionally, how many bytes to read from the entry.
     * @return string The entry's content, or an empty string if not available.
     */
    public function EntryRead(int $Bytes = -1): string
    {
        if ($Bytes < 0 || $Bytes > $this->CurrentSize) {
            $Bytes = $this->CurrentSize;
        }
        return $Bytes > 0 ? (string)\substr($this->Data, $this->CurrentStart, $Bytes) : '';
    }

    /**
     * Return the compressed size of the entry at the current entry pointer.
     * Note: Tar doesn't compress, so in this case, it's the same as the uncompressed size.
     *
     * @return int
     */
    public function EntryCompressedSize(): int
    {
        return $this->CurrentSize;
    }

    /**
     * Return the actual size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryActualSize(): int
    {
        return $this->CurrentSize;
    }

    /**
     * Return whether the entry at the current entry pointer is a directory.
     *
     * @return bool True = Is a directory. False = Isn't a directory.
     */
    public function EntryIsDirectory(): bool
    {
        return $this->CurrentIsDirectory;
    }

    /**
     * Return whether the entry at the current entry pointer is encrypted.
     *
     * @return false Tar doesn't use encryption.
     */
    public function EntryIsEncrypted(): bool
    {
        return false;
    }

    /**
     * Return the reported internal CRC hash for the entry, if it exists.
     *
     * @return string Empty because Tar doesn't provide internal CRCs.
     */
    public function EntryCRC(): string
    {
        return '';
    }

    /**
     * Return the name of the entry at the current entry pointer.
     *
     * @return string The name of the entry at the current entry pointer, or an
     *      empty string if there's no entry or if the entry pointer is invalid.
     */
    public function EntryName(): string
    {
        return $this->CurrentName;
    }

    /**
     * Reads a size field (octal, or, as GNU tar writes for sizes too large for
     * octal, base-256).
     *
     * @param string $Field The field's bytes.
     * @return int The size (never negative).
     */
    private static function parseSize(string $Field): int
    {
        if ($Field === '') {
            return 0;
        }
        $First = \ord(\substr($Field, 0, 1));
        if ($First & 0x80) {
            if ($First & 0x40) {
                return 0;
            }
            $Value = $First & 0x3F;
            for ($Index = 1, $Length = \strlen($Field); $Index < $Length; $Index++) {
                if ($Value > (\PHP_INT_MAX >> 8)) {
                    return \PHP_INT_MAX;
                }
                $Value = ($Value << 8) + \ord($Field[$Index]);
            }
            return $Value;
        }
        $Octal = \preg_replace('/[^0-7]/', '', $Field);
        if ($Octal === '') {
            return 0;
        }
        $Value = \octdec($Octal);
        return $Value >= \PHP_INT_MAX ? \PHP_INT_MAX : (int)$Value;
    }

    /**
     * Reads the records of a PAX extended header.
     *
     * @param string $Data The extended header's content.
     * @return array The records (key => value).
     */
    private static function parsePax(string $Data): array
    {
        $Out = [];
        $Position = 0;
        $Length = \strlen($Data);
        while ($Position < $Length) {
            $Space = \strpos($Data, ' ', $Position);
            if ($Space === false || !\ctype_digit($Size = \substr($Data, $Position, $Space - $Position)) || (int)$Size < 1) {
                break;
            }
            $Record = \substr($Data, $Space + 1, (int)$Size - ($Space - $Position) - 1);
            $Equals = \strpos($Record, '=');
            if ($Equals !== false) {
                $Out[\substr($Record, 0, $Equals)] = \rtrim(\substr($Record, $Equals + 1), "\n");
            }
            $Position += (int)$Size;
        }
        return $Out;
    }

    /**
     * Move the entry pointer ahead.
     *
     * @return bool False if there aren't any more entries.
     */
    public function EntryNext(): bool
    {
        $LongName = '';
        $PaxName = '';
        $PaxSize = -1;
        while ($this->Offset + 512 <= $this->TotalSize) {
            $Header = \substr($this->Data, $this->Offset, 512);

            /** Blocks of nothing (the padding, and the end-of-archive marker) aren't entries. */
            if (\strspn($Header, "\0") === 512) {
                $this->Offset += 512;
                continue;
            }

            $Type = $Header[156];
            $Start = $this->Offset + 512;
            $Size = self::parseSize(\substr($Header, 124, 12));
            $Declared = $Size;
            if ($Size > $this->TotalSize - $Start) {
                $Size = $this->TotalSize - $Start;
                $this->Truncated = true;
            }
            $Next = $Start + ((int)(($Size + 511) >> 9) << 9);
            $this->Offset = $Next;

            /** GNU long names (and long link targets), and PAX headers, describe the entry after them. */
            if ($Type === 'L' || $Type === 'K') {
                if ($Type === 'L') {
                    $LongName = \strtok(\substr($this->Data, $Start, \min($Size, 65536)), "\0");
                    $LongName = $LongName === false ? '' : $LongName;
                }
                continue;
            }
            if ($Type === 'x' || $Type === 'g') {
                if ($Type === 'x') {
                    $Pax = self::parsePax((string)\substr($this->Data, $Start, \min($Size, 1048576)));
                    $PaxName = $Pax['path'] ?? $PaxName;
                    if (isset($Pax['size']) && \ctype_digit($Pax['size'])) {
                        $PaxSize = (int)$Pax['size'];
                    }
                }
                continue;
            }

            /** A PAX header can replace the size. */
            if ($PaxSize >= 0) {
                $Size = $PaxSize;
                if ($Size > $this->TotalSize - $Start) {
                    $Size = $this->TotalSize - $Start;
                    $this->Truncated = true;
                }
                $this->Offset = $Start + ((int)(($Size + 511) >> 9) << 9);
            }

            /** The name. */
            $Name = (string)\strtok(\substr($Header, 0, 100), "\0");
            if (\substr($Header, 257, 6) === "ustar\0") {
                $Prefix = (string)\strtok(\substr($Header, 345, 155), "\0");
                if ($Prefix !== '') {
                    $Name = $Prefix . '/' . $Name;
                }
            }
            if ($PaxName !== '') {
                $Name = $PaxName;
            } elseif ($LongName !== '') {
                $Name = $LongName;
            }
            $this->CurrentName = \preg_replace('/[^\x20-\xFF]/', '', $Name);
            $this->CurrentSize = $Size;
            $this->CurrentStart = $Start;
            $Separator = \substr($this->CurrentName, -1, 1);
            $this->CurrentIsDirectory = $Type === '5' || (($Separator === '\\' || $Separator === '/') && $Size === 0);
            return true;
        }
        return false;
    }
}
