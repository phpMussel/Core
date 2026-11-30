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
 * This file: Phar handler (last modified: 2026.11.30).
 */

namespace phpMussel\Core;

/**
 * Treats a PHP archive (phar) as a pseudo-archive.
 *
 * Phar files are parsed here by hand, directly from the bytes. This class never
 * uses the "phar://" stream wrapper, never opens the file as a Phar object, and
 * never unserializes anything (a phar's metadata is serialized PHP, which is
 * what makes phars dangerous to open at all, see CVE-2020-4043 and the
 * "phar deserialization" class of attacks). The metadata is exposed as it is,
 * as plain data, for the scanner to look at.
 *
 * What gets exposed:
 *
 * - ".phar/stub.php": The stub (the PHP code in front of the manifest).
 * - ".phar/metadata": The phar's metadata, if it has any (still serialized).
 * - ".phar/metadata/<name>": The metadata of an individual file, if it has any.
 * - Each file in the phar (decompressed, if it was stored compressed).
 *
 * @link https://www.php.net/manual/en/phar.fileformat.php
 */
class PharHandler extends ArchiveHandler
{
    /** The token which ends the stub. */
    public const HALT = '__HALT_COMPILER();';

    /** The maximum number of entries that will be exposed. */
    private const MAX_ENTRIES = 10000;

    /** How many occurrences of the token we'll consider as the stub's end. */
    private const MAX_STUB_CANDIDATES = 4;

    /** The default maximum size of any one exposed entry. */
    public const DEFAULT_MAX_ENTRY_SIZE = 33554432;

    /** The default maximum combined size of all exposed entries. */
    public const DEFAULT_MAX_TOTAL_SIZE = 134217728;

    /** Entry flag: Content is deflated. */
    private const FLAG_GZ = 0x1000;

    /** Entry flag: Content is compressed with bzip2. */
    private const FLAG_BZ = 0x2000;

    /** @var array The entries to expose (each with Name, Data, CompressedSize and CRC). */
    private $Entries = [];

    /** @var int The entry pointer. */
    private $Cursor = -1;

    /** @var int Running total of exposed data. */
    private $Total = 0;

    /** @var int The maximum size of any one exposed entry. */
    private $MaxEntrySize = self::DEFAULT_MAX_ENTRY_SIZE;

    /** @var int The maximum combined size of all exposed entries. */
    private $MaxTotalSize = self::DEFAULT_MAX_TOTAL_SIZE;

    /** @var string Where temporary files may be written (needed for BZ). */
    private $TempPath = '';

    /**
     * Construct the object.
     *
     * @param string $Data The content of the phar.
     * @param int $MaxEntrySize Maximum size (in bytes) of any one exposed entry (zero or less for the default).
     * @param int $MaxTotalSize Maximum combined size (in bytes) of all exposed entries (zero or less for the default).
     * @param string $TempPath Where temporary files may be written (empty for the system's default location).
     */
    public function __construct(string $Data, int $MaxEntrySize = 0, int $MaxTotalSize = 0, string $TempPath = '')
    {
        if ($MaxEntrySize > 0) {
            $this->MaxEntrySize = $MaxEntrySize;
        }
        if ($MaxTotalSize > 0) {
            $this->MaxTotalSize = $MaxTotalSize;
        }
        $this->TempPath = $TempPath;

        /** Don't let exposing content exhaust PHP's memory (scanning an entry needs several times as much as the entry itself). */
        $Headroom = self::memoryHeadroom($this->MaxTotalSize * 4);
        $this->MaxTotalSize = (int)\min($this->MaxTotalSize, \max(1048576, \intdiv($Headroom, 4)));
        $this->MaxEntrySize = (int)\min($this->MaxEntrySize, \max(1048576, \intdiv($Headroom, 8)), $this->MaxTotalSize);

        /** Find the end of the stub, and try each candidate until one has a valid manifest. */
        $Pos = 0;
        for ($Try = 0; $Try < self::MAX_STUB_CANDIDATES; $Try++) {
            $Pos = \strpos($Data, self::HALT, $Pos);
            if ($Pos === false) {
                break;
            }
            $Pos += \strlen(self::HALT);
            if ($this->parse($Data, $Pos)) {
                $this->ErrorState = 0;
                return;
            }
            $this->Entries = [];
            $this->Total = 0;
            $this->Truncated = false;
        }
        $this->ErrorState = 2;
    }

    /**
     * Quickly checks whether data could be a phar (without parsing it).
     *
     * @param string $Data The data to check.
     * @return bool
     */
    public static function mightBe(string $Data): bool
    {
        return \strpos($Data, self::HALT) !== false;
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
        $Data = $this->Entries[$this->Cursor]['Data'];
        return $Bytes > -1 ? \substr($Data, 0, $Bytes) : $Data;
    }

    /**
     * Return the compressed size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryCompressedSize(): int
    {
        return $this->Entries[$this->Cursor]['CompressedSize'] ?? 0;
    }

    /**
     * Return the actual size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryActualSize(): int
    {
        return isset($this->Entries[$this->Cursor]) ? \strlen($this->Entries[$this->Cursor]['Data']) : 0;
    }

    /**
     * Return whether the entry at the current entry pointer is a directory.
     *
     * @return false Exposed entries are never directories.
     */
    public function EntryIsDirectory(): bool
    {
        return false;
    }

    /**
     * Return whether the entry at the current entry pointer is encrypted.
     *
     * @return false Phars don't use encryption.
     */
    public function EntryIsEncrypted(): bool
    {
        return false;
    }

    /**
     * Return the reported internal CRC hash for the entry, if it exists.
     *
     * @return string The CRC32 (as hexadecimal), or empty when it can't be checked (as when the entry was cut short).
     */
    public function EntryCRC(): string
    {
        return $this->Entries[$this->Cursor]['CRC'] ?? '';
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
     * Parse the manifest and the files after it.
     *
     * @param string $Data The phar.
     * @param int $Pos Where the stub's end token ends.
     * @return bool False when this isn't a usable phar.
     */
    private function parse(string $Data, int $Pos): bool
    {
        $Len = \strlen($Data);
        $StubEnd = $Pos;

        /** The token may be followed by whitespace, a closing tag, and a line ending. */
        if (($Data[$Pos] ?? '') === ' ') {
            $Pos++;
        }
        if (\substr($Data, $Pos, 2) === '?>') {
            $Pos += 2;
            if (\substr($Data, $Pos, 2) === "\r\n") {
                $Pos += 2;
            } elseif (($Data[$Pos] ?? '') === "\n") {
                $Pos++;
            }
        }

        /** The manifest's fixed part: length, file count, API version, flags, alias length. */
        if ($Pos + 18 > $Len) {
            return false;
        }
        $ManifestLen = self::u32($Data, $Pos);
        $Count = self::u32($Data, $Pos + 4);
        $AliasLen = self::u32($Data, $Pos + 14);
        $ManifestEnd = $Pos + 4 + $ManifestLen;

        /** Sanity checks (every file needs at least 24 bytes of manifest). */
        if (
            $ManifestLen < 14 ||
            $ManifestEnd > $Len ||
            $Count * 24 > $ManifestLen ||
            $Pos + 18 + $AliasLen + 4 > $ManifestEnd
        ) {
            return false;
        }

        /** The stub is PHP code, which is what makes it the most interesting part of a phar. */
        $Stub = \substr($Data, 0, $StubEnd);
        $this->addEntry('.phar/stub.php', $Stub, \strlen($Stub), \hash('crc32b', $Stub));

        /** Global metadata. */
        $Cursor = $Pos + 18 + $AliasLen;
        $MetaLen = self::u32($Data, $Cursor);
        $Cursor += 4;
        if ($MetaLen > 0) {
            if ($Cursor + $MetaLen > $ManifestEnd) {
                return false;
            }
            $this->addMetadata('.phar/metadata', \substr($Data, $Cursor, $MetaLen));
            $Cursor += $MetaLen;
        }

        /** Read the file table. */
        $Files = [];
        for ($Index = 0; $Index < $Count; $Index++) {
            if ($Cursor + 4 > $ManifestEnd) {
                return false;
            }
            $NameLen = self::u32($Data, $Cursor);
            if ($Cursor + 4 + $NameLen + 24 > $ManifestEnd) {
                return false;
            }
            $Name = \substr($Data, $Cursor + 4, $NameLen);
            $Cursor += 4 + $NameLen;
            $File = [
                'Name' => \preg_replace('~[\x00-\x1F]~', '', $Name),
                'Size' => self::u32($Data, $Cursor),
                'Compressed' => self::u32($Data, $Cursor + 8),
                'CRC' => self::u32($Data, $Cursor + 12),
                'Flags' => self::u32($Data, $Cursor + 16)
            ];
            $MetaLen = self::u32($Data, $Cursor + 20);
            $Cursor += 24;
            if ($MetaLen > 0) {
                if ($Cursor + $MetaLen > $ManifestEnd) {
                    return false;
                }
                $File['Meta'] = \substr($Data, $Cursor, $MetaLen);
                $Cursor += $MetaLen;
            }
            $Files[] = $File;
        }

        /** The files' contents follow the manifest, one after the other. */
        $Offset = $ManifestEnd;
        foreach ($Files as $File) {
            if (isset($File['Meta']) && !$this->addMetadata('.phar/metadata/' . $File['Name'], $File['Meta'])) {
                return true;
            }
            $Stored = \substr($Data, $Offset, $File['Compressed']);
            $Offset += $File['Compressed'];
            if (\strlen($Stored) < $File['Compressed']) {
                /** Cut short. What's there is still worth looking at, but can't be verified. */
                $this->Truncated = true;
            }
            if (!$this->addFile($File, $Stored)) {
                return true;
            }
            if ($Offset > $Len) {
                break;
            }
        }
        return true;
    }

    /**
     * Decodes and adds one of the phar's files.
     *
     * @param array $File The file's manifest information.
     * @param string $Stored The file's stored content.
     * @return bool False when a limit has been reached (nothing more should be added).
     */
    private function addFile(array $File, string $Stored): bool
    {
        $Complete = \strlen($Stored) === $File['Compressed'];
        $Max = $this->MaxEntrySize;
        if ($File['Flags'] & self::FLAG_GZ) {
            $Data = $this->inflate($Stored, $Max, $Complete);
        } elseif ($File['Flags'] & self::FLAG_BZ) {
            $Data = $this->unbzip($Stored, $Max, $Complete);
        } else {
            $Data = $Stored;
        }
        if (\strlen($Data) > $Max) {
            $Data = \substr($Data, 0, $Max);
            $Complete = false;
            $this->Truncated = true;
        }

        /** The entry is only verifiable when everything made it through (otherwise the scanner would reject it as tampered). */
        $CRC = $Complete ? \sprintf('%08x', $File['CRC']) : '';
        return $this->addEntry($File['Name'], $Data, $File['Compressed'], $CRC);
    }

    /**
     * Adds metadata as an entry (it's never unserialized).
     *
     * @param string $Name The entry name to use.
     * @param string $Meta The raw metadata.
     * @return bool False when a limit has been reached.
     */
    private function addMetadata(string $Name, string $Meta): bool
    {
        return $this->addEntry($Name, $Meta, \strlen($Meta), '');
    }

    /**
     * Adds an entry, subject to the limits.
     *
     * @param string $Name The entry's name.
     * @param string $Data The entry's content.
     * @param int $CompressedSize The size of the entry before it was decoded.
     * @param string $CRC The CRC to be verified against (or empty for none).
     * @return bool False when a limit has been reached (nothing more should be added).
     */
    private function addEntry(string $Name, string $Data, int $CompressedSize, string $CRC): bool
    {
        $Len = \strlen($Data);
        if ($Len === 0) {
            return true;
        }
        if (\count($this->Entries) >= self::MAX_ENTRIES || $this->Total + $Len > $this->MaxTotalSize) {
            $this->Truncated = true;
            return false;
        }
        $this->Total += $Len;
        $this->Entries[] = ['Name' => $Name, 'Data' => $Data, 'CompressedSize' => $CompressedSize, 'CRC' => $CRC];
        return true;
    }

    /**
     * Inflates raw deflate data, limiting the size of the output.
     *
     * @param string $In The deflated data.
     * @param int $Max The maximum number of bytes to return.
     * @param bool $Complete Set to false when the result is known to be incomplete.
     * @return string The inflated data.
     */
    private function inflate(string $In, int $Max, bool &$Complete): string
    {
        if (!\function_exists('inflate_init')) {
            $Complete = false;
            $this->Truncated = true;
            return '';
        }
        \set_error_handler(function (): bool {
            return true;
        });
        $Out = '';
        $Context = \inflate_init(\ZLIB_ENCODING_RAW);
        $Ended = false;
        if ($Context !== false) {
            for ($Offset = 0, $Len = \strlen($In); $Offset < $Len; $Offset += 8192) {
                $Piece = \inflate_add($Context, \substr($In, $Offset, 8192));
                if ($Piece === false) {
                    break;
                }
                $Out .= $Piece;
                if (\strlen($Out) > $Max) {
                    $Out = \substr($Out, 0, $Max);
                    $this->Truncated = true;
                    $Complete = false;
                    break;
                }
                if (\inflate_get_status($Context) === \ZLIB_STREAM_END) {
                    $Ended = true;
                    break;
                }
            }
        }
        \restore_error_handler();
        if (!$Ended && $Complete && \strlen($Out) <= $Max) {
            /** Damaged or cut short. What was recovered is exposed, but isn't verifiable. */
            $Complete = false;
        }
        return $Out;
    }

    /**
     * Decompresses bzip2 data, limiting the size of the output.
     *
     * @param string $In The compressed data.
     * @param int $Max The maximum number of bytes to return.
     * @param bool $Complete Set to false when the result is known to be incomplete.
     * @return string The decompressed data.
     */
    private function unbzip(string $In, int $Max, bool &$Complete): string
    {
        $Object = new CompressionHandler($In, $Max, $this->TempPath);
        if ($Object->TryBz() !== 0) {
            $Complete = false;
            $this->Truncated = true;
            return '';
        }
        if ($Object->Truncated) {
            $Complete = false;
            $this->Truncated = true;
        }
        return $Object->Data;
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
