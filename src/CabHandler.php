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
 * This file: Cabinet (CAB) handler (last modified: 2026.12.01).
 */

namespace phpMussel\Core;

/**
 * Reads Microsoft Cabinet (CAB) files, without needing any extension or
 * external program.
 *
 * Supported: Cabinets with no compression, with MSZIP compression (which needs
 * the zlib extension, as the Deflate coder in 7z archives does), and with LZX
 * compression (see LzxDecoder).
 *
 * Not supported (the cabinet is still read, but the contents of folders which
 * need these can't be exposed, which is reported through the "Truncated"
 * property): Quantum compression, and files which continue into or from other
 * cabinets (only what's in this cabinet can be exposed).
 *
 * Anything which the cabinet declares is treated as untrustworthy: sizes are
 * never used to allocate anything, the amount of work done is limited (including
 * when folders overlap one another), decoding is limited by the total and
 * per-entry size limits (and by a time budget), and anything which doesn't make
 * sense stops the reading of the cabinet without throwing.
 *
 * @link https://learn.microsoft.com/en-us/previous-versions/bb267310(v=vs.85)
 */
class CabHandler extends ArchiveHandler
{
    /** The magic number identifying a cabinet. */
    public const SIGNATURE = 'MSCF';

    /** The default maximum size of any one exposed entry. */
    public const DEFAULT_MAX_ENTRY_SIZE = 33554432;

    /** The default maximum combined size of all exposed entries. */
    public const DEFAULT_MAX_TOTAL_SIZE = 134217728;

    /** What to use as the time budget (in seconds) when PHP doesn't limit execution time. */
    private const DEFAULT_TIME_BUDGET = 30.0;

    /** The most data blocks that will be stepped through in total (whatever the cabinet claims). */
    private const MAX_BLOCK_STEPS = 2000000;

    /** The compression types. */
    private const TYPE_NONE = 0;
    private const TYPE_MSZIP = 1;
    private const TYPE_QUANTUM = 2;
    private const TYPE_LZX = 3;

    /** @var array The files (each with Name, Folder, Offset and Size). */
    private $Files = [];

    /** @var array The folders (each with Start, Blocks, Type and Need). */
    private $Folders = [];

    /** @var int The entry pointer. */
    private $Cursor = -1;

    /** @var array|null The current entry, once it's been worked out. */
    private $Current = null;

    /** @var array|null The decoded folder currently being read from. */
    private $Cache = null;

    /** @var int Running total of decoded data. */
    private $Total = 0;

    /** @var int How many data blocks have been stepped through. */
    private $Steps = 0;

    /** @var int The maximum size of any one exposed entry. */
    private $MaxEntrySize = self::DEFAULT_MAX_ENTRY_SIZE;

    /** @var int The maximum combined size of all decoded data. */
    private $MaxTotalSize = self::DEFAULT_MAX_TOTAL_SIZE;

    /** @var float How much time (in seconds) is left for decoding. */
    private $TimeLeft = 0.0;

    /** @var int How many reserved bytes each data block has. */
    private $DataReserve = 0;

    /** @var string The cabinet. */
    private $D = '';

    /**
     * Construct the object.
     *
     * @param string $Data The content of the cabinet.
     * @param int $MaxEntrySize Maximum size (in bytes) of any one exposed entry (zero or less for the default).
     * @param int $MaxTotalSize Maximum combined size (in bytes) of all decoded data (zero or less for the default).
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
        if (\substr($Data, 0, 4) !== self::SIGNATURE || \strlen($Data) < 36) {
            $this->ErrorState = 2;
            return;
        }
        $this->ErrorState = 0;
        if ($TimeBudget <= 0.0) {
            $Max = (float)\ini_get('max_execution_time');
            $TimeBudget = $Max > 0.0 ? $Max / 3 : self::DEFAULT_TIME_BUDGET;
        }
        $this->TimeLeft = $TimeBudget;

        /** Don't let decoding exhaust PHP's memory (scanning an entry needs several times as much as the entry itself). */
        $Headroom = self::memoryHeadroom($this->MaxTotalSize * 4);
        $this->MaxTotalSize = (int)\min($this->MaxTotalSize, \max(1048576, \intdiv($Headroom, 4)));
        $this->MaxEntrySize = (int)\min($this->MaxEntrySize, \max(1048576, \intdiv($Headroom, 8)), $this->MaxTotalSize);
        $this->D = $Data;
        if (!$this->parse()) {
            /** The cabinet couldn't be read as far as we needed to. Whatever couldn't be read, couldn't be scanned. */
            $this->Truncated = true;
            $this->Files = [];
        }
    }

    /**
     * Return the content of the entry at the current entry pointer.
     *
     * @param int $Bytes Optional number of bytes to read.
     * @return string The entry's content.
     */
    public function EntryRead(int $Bytes = -1): string
    {
        $Data = $this->load();
        return $Bytes > -1 ? \substr($Data, 0, $Bytes) : $Data;
    }

    /**
     * Return the compressed size of the entry at the current entry pointer.
     *
     * @return int Unknown for individual entries in cabinets (folders are compressed as a whole), so the size of the content.
     */
    public function EntryCompressedSize(): int
    {
        return \strlen($this->load());
    }

    /**
     * Return the actual size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryActualSize(): int
    {
        return \strlen($this->load());
    }

    /**
     * Return whether the entry at the current entry pointer is a directory.
     *
     * @return false Cabinets only list files.
     */
    public function EntryIsDirectory(): bool
    {
        return false;
    }

    /**
     * Return whether the entry at the current entry pointer is encrypted.
     *
     * @return false Cabinets don't use encryption.
     */
    public function EntryIsEncrypted(): bool
    {
        return false;
    }

    /**
     * Return the reported internal CRC hash for the entry, if it exists.
     *
     * @return string Empty because cabinets don't provide one for files.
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
        return $this->Files[$this->Cursor]['Name'] ?? '';
    }

    /**
     * Move the entry pointer ahead.
     *
     * @return bool False if there aren't any more entries.
     */
    public function EntryNext(): bool
    {
        $this->Cursor++;
        $this->Current = null;
        return isset($this->Files[$this->Cursor]);
    }

    /**
     * Works out the content of the current entry.
     *
     * @return string
     */
    private function load(): string
    {
        if ($this->Current !== null) {
            return $this->Current;
        }
        $this->Current = '';
        $File = $this->Files[$this->Cursor] ?? null;
        if ($File === null || $File['Folder'] < 0) {
            return '';
        }
        $Size = $File['Size'];
        if ($Size > $this->MaxEntrySize) {
            $Size = $this->MaxEntrySize;
            $this->Truncated = true;
        }
        $Folder = $this->folderData($File['Folder']);
        $Data = (string)\substr($Folder['Data'], $File['Offset'], $Size);
        if (\strlen($Data) < $Size) {
            $this->Truncated = true;
        }
        $this->Current = $Data;
        return $Data;
    }

    /**
     * Gets the decoded content of a folder (decoding it if it isn't what's currently cached).
     *
     * @param int $Index The folder's index.
     * @return array The folder's Data.
     */
    private function folderData(int $Index): array
    {
        if ($this->Cache !== null && $this->Cache['Index'] === $Index) {
            return $this->Cache;
        }
        $this->Cache = ['Index' => $Index, 'Data' => ''];
        $Folder = $this->Folders[$Index] ?? null;
        if ($Folder === null) {
            return $this->Cache;
        }

        /** There's no point decoding more of a folder than what its files need. */
        $Cap = \min($Folder['Need'], $this->MaxTotalSize - $this->Total);
        if ($Cap < $Folder['Need']) {
            $this->Truncated = true;
        }
        if ($Cap > 0) {
            $Data = $this->decodeFolder($Folder, $Cap);
            $this->Total += \strlen($Data);
            $this->Cache['Data'] = $Data;
        }
        return $this->Cache;
    }

    /**
     * Reads the headers.
     *
     * @return bool False when the cabinet doesn't make sense.
     */
    private function parse(): bool
    {
        $D = $this->D;
        $Len = \strlen($D);
        $FilesAt = self::u32($D, 16);
        $FolderCount = self::u16($D, 26);
        $FileCount = self::u16($D, 28);
        $Flags = self::u16($D, 30);
        $P = 36;
        $FolderReserve = 0;
        if ($Flags & 4) {
            if ($P + 4 > $Len) {
                return false;
            }
            $HeaderReserve = self::u16($D, $P);
            $FolderReserve = \ord($D[$P + 2]);
            $this->DataReserve = \ord($D[$P + 3]);
            $P += 4 + $HeaderReserve;
        }

        /** The names of the previous and next cabinets (they aren't needed, but they're in the way). */
        for ($I = 0, $Strings = ($Flags & 1 ? 2 : 0) + ($Flags & 2 ? 2 : 0); $I < $Strings; $I++) {
            if ($P >= $Len || ($End = \strpos($D, "\0", $P)) === false || $End - $P > 255) {
                return false;
            }
            $P = $End + 1;
        }

        /** The folders. */
        for ($I = 0; $I < $FolderCount; $I++) {
            if ($P + 8 > $Len) {
                return false;
            }
            $this->Folders[$I] = [
                'Start' => self::u32($D, $P),
                'Blocks' => self::u16($D, $P + 4),
                'Type' => self::u16($D, $P + 6) & 0x1FFF,
                'Need' => 0
            ];
            $P += 8 + $FolderReserve;
        }

        /** The files. */
        $P = $FilesAt;
        for ($I = 0; $I < $FileCount; $I++) {
            if ($P + 17 > $Len) {
                return false;
            }
            $Size = self::u32($D, $P);
            $Offset = self::u32($D, $P + 4);
            $Folder = self::u16($D, $P + 8);
            $Attributes = self::u16($D, $P + 14);
            $End = \strpos($D, "\0", $P + 16);
            if ($End === false || $End - $P - 16 > 4096) {
                return false;
            }
            $Name = \str_replace('\\', '/', \substr($D, $P + 16, $End - $P - 16));
            $Name = \preg_replace('~[\x00-\x1F]~', '', $Name);
            $P = $End + 1;
            if ($Folder >= 0xFFFD) {
                /** Continued from or into another cabinet. Only what's in this cabinet can be exposed. */
                $this->Truncated = true;
                if ($Folder === 0xFFFE && $FolderCount > 0) {
                    $Folder = $FolderCount - 1;
                } else {
                    $Folder = -1;
                }
            } elseif ($Folder >= $FolderCount) {
                return false;
            }
            $this->Files[] = ['Name' => $Name, 'Folder' => $Folder, 'Offset' => $Offset, 'Size' => $Size];
            if ($Folder >= 0) {
                $Want = $Offset + \min($Size, $this->MaxEntrySize);
                if ($Want > $this->Folders[$Folder]['Need']) {
                    $this->Folders[$Folder]['Need'] = $Want;
                }
            }
        }
        return true;
    }

    /**
     * Decodes (the start of) a folder.
     *
     * @param array $Folder The folder.
     * @param int $Cap The most that should be decoded.
     * @return string The folder's content.
     */
    private function decodeFolder(array $Folder, int $Cap): string
    {
        $Type = $Folder['Type'] & 0x0F;
        $Lzx = null;
        if ($Type === self::TYPE_LZX) {
            $Lzx = new LzxDecoder(($Folder['Type'] >> 8) & 0x1F);
        }
        if (($Type !== self::TYPE_NONE && $Type !== self::TYPE_MSZIP && $Lzx === null) || ($Lzx !== null && $Lzx->Corrupt)) {
            /** Quantum (or something which isn't known), or an LZX window size which doesn't exist. */
            $this->Truncated = true;
            return '';
        }
        if ($Type === self::TYPE_MSZIP && !\function_exists('inflate_init')) {
            $this->Truncated = true;
            return '';
        }
        $Len = \strlen($this->D);
        $P = $Folder['Start'];
        $Out = '';
        $Deadline = \microtime(true) + $this->TimeLeft;
        $Started = \microtime(true);
        for ($I = 0; $I < $Folder['Blocks']; $I++) {
            if (\strlen($Out) >= $Cap) {
                break;
            }
            if (++$this->Steps > self::MAX_BLOCK_STEPS || \microtime(true) > $Deadline) {
                $this->Truncated = true;
                break;
            }
            if ($P + 8 + $this->DataReserve > $Len) {
                $this->Truncated = true;
                break;
            }
            $Compressed = self::u16($this->D, $P + 4);
            $Uncompressed = self::u16($this->D, $P + 6);
            $P += 8 + $this->DataReserve;
            $Payload = \substr($this->D, $P, $Compressed);
            $P += $Compressed;
            if (\strlen($Payload) < $Compressed) {
                $this->Truncated = true;
                break;
            }
            if ($Type === self::TYPE_NONE) {
                $Block = $Payload;
            } elseif ($Lzx !== null) {
                $Block = $Lzx->frame($Payload, $Uncompressed);
                if ($Block === null) {
                    $this->Truncated = true;
                    break;
                }
            } else {
                $Block = $this->mszip($Payload, $Uncompressed, \substr($Out, -32768));
                if ($Block === null) {
                    $this->Truncated = true;
                    break;
                }
            }
            $Out .= $Block;
        }
        $this->TimeLeft = \max(0.0, $this->TimeLeft - (\microtime(true) - $Started));
        if (\strlen($Out) > $Cap) {
            $Out = \substr($Out, 0, $Cap);
        }
        return $Out;
    }

    /**
     * Decodes one MSZIP block (a complete Deflate stream which may refer to the data before it).
     *
     * @param string $Payload The block as it's stored (beginning with "CK").
     * @param int $Size How large the block says it will be when decoded.
     * @param string $Dictionary The data before the block (the last 32 KiB of it).
     * @return string|null The decoded block, or null if it couldn't be decoded.
     */
    private function mszip(string $Payload, int $Size, string $Dictionary): ?string
    {
        if (\substr($Payload, 0, 2) !== 'CK') {
            return null;
        }
        $Options = $Dictionary === '' ? [] : ['dictionary' => $Dictionary];
        \set_error_handler(function (): bool {
            return true;
        });
        $Out = '';
        $Context = \inflate_init(\ZLIB_ENCODING_RAW, $Options);
        $Ended = false;
        if ($Context !== false) {
            /** Fed in small pieces, because a few bytes of Deflate can become many. */
            for ($Offset = 2, $Len = \strlen($Payload); $Offset < $Len; $Offset += 512) {
                $Piece = \inflate_add($Context, \substr($Payload, $Offset, 512));
                if ($Piece === false) {
                    break;
                }
                $Out .= $Piece;
                if (\strlen($Out) > $Size || \inflate_get_status($Context) === \ZLIB_STREAM_END) {
                    $Ended = true;
                    break;
                }
            }
        }
        \restore_error_handler();
        if (!$Ended && \strlen($Out) < $Size) {
            /** Damaged or cut short, but whatever came out is better than nothing. */
            return $Out === '' ? null : $Out;
        }
        return \substr($Out, 0, $Size);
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
