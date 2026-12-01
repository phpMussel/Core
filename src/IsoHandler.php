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
 * This file: ISO 9660 handler (last modified: 2026.12.01).
 */

namespace phpMussel\Core;

/**
 * Reads ISO 9660 disc images (".iso"), without needing any extension or external
 * program, and without mounting anything.
 *
 * Every directory tree the image carries is walked: the primary one (with Rock
 * Ridge names, when there are any) and Joliet ones. Operating systems differ in
 * which of these they present, so a file which is only listed in one of them
 * would otherwise be one that isn't scanned. Files which are listed more than
 * once (the same place on the disc, and the same size) are only exposed once.
 *
 * Supported: Images made of plain 2048 byte sectors, and raw ones (2352 byte
 * sectors, and 2336 byte mode 2 ones); the extended attribute record length;
 * files in several extents; and files compressed with zisofs (a Rock Ridge
 * extension used by some Linux live discs, in which files are stored as blocks
 * of zlib data; they're exposed decompressed, which needs the zlib extension).
 *
 * Not supported (the image is still read, and anything which can't be exposed
 * is reported through the "Truncated" property): Logical block sizes other than
 * 2048, and interleaved files.
 *
 * Nothing in an image is compressed, so there's nothing which can decompress
 * into more than it is. The amount exposed is still limited by the total and
 * per-entry size limits (so that files which overlap one another can't be used
 * to make a small image expose a lot), and everything which the image declares
 * is treated as untrustworthy: loops are detected, counts and depths are
 * limited, and reading never throws.
 *
 * @link https://wiki.osdev.org/ISO_9660
 */
class IsoHandler extends ArchiveHandler
{
    /** The default maximum size of any one exposed entry. */
    public const DEFAULT_MAX_ENTRY_SIZE = 33554432;

    /** The default maximum combined size of all exposed entries. */
    public const DEFAULT_MAX_TOTAL_SIZE = 134217728;

    /** The size of a logical block (the only one which is supported). */
    private const BLOCK = 2048;

    /** The most entries which will be exposed. */
    private const MAX_ENTRIES = 100000;

    /** The most directories which will be walked. */
    private const MAX_DIRECTORIES = 50000;

    /** The largest a directory can be (anything larger isn't a real directory). */
    private const MAX_DIRECTORY_SIZE = 67108864;

    /** The signature which begins the data of a zisofs file. */
    private const ZISOFS_MAGIC = "\x37\xE4\x53\x96\xC9\xDB\xD6\x07";

    /** How deep directories will be followed. */
    private const MAX_DEPTH = 64;

    /** @var array The entries to expose (each with Name, Extents and Length). */
    private $Entries = [];

    /** @var int The entry pointer. */
    private $Cursor = -1;

    /** @var string The image. */
    private $D = '';

    /** @var int The length of the image. */
    private $Len = 0;

    /** @var int How many bytes each sector takes up in the image. */
    private $SectorSize = 2048;

    /** @var int Where in each sector the 2048 bytes of data begin. */
    private $DataOffset = 0;

    /** @var int The maximum size of any one exposed entry. */
    private $MaxEntrySize = self::DEFAULT_MAX_ENTRY_SIZE;

    /** @var int The maximum combined size of all exposed entries. */
    private $MaxTotalSize = self::DEFAULT_MAX_TOTAL_SIZE;

    /** @var int Running total of exposed bytes. */
    private $Total = 0;

    /** @var array The (first extent and size) of files which have already been exposed, and which entry each is. */
    private $Seen = [];

    /** @var array|null The entry which was last decompressed (its index, and its content), for zisofs files. */
    private $Decoded = null;

    /**
     * Works out whether data looks like an ISO 9660 image (the first volume
     * descriptor, which begins at the 17th sector).
     *
     * @param string $Data The data.
     * @return bool
     */
    public static function mightBe(string $Data): bool
    {
        return self::layout($Data) !== null;
    }

    /**
     * Construct the object.
     *
     * @param string $Data The content of the image.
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
        $Layout = self::layout($Data);
        if ($Layout === null) {
            $this->ErrorState = 2;
            return;
        }
        $this->SectorSize = $Layout[0];
        $this->DataOffset = $Layout[1];
        $this->D = $Data;
        $this->Len = \strlen($Data);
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
        if ($E['Zf'] !== null) {
            $Content = $this->zisofs();
            return $Bytes > -1 ? \substr($Content, 0, $Bytes) : $Content;
        }
        $Want = $Bytes > -1 ? \min($Bytes, $E['Length']) : $E['Length'];
        return $this->readExtents($E['Extents'], $Want);
    }

    /**
     * Return the compressed size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryCompressedSize(): int
    {
        if (!isset($this->Entries[$this->Cursor])) {
            return 0;
        }
        return \array_sum(\array_column($this->Entries[$this->Cursor]['Extents'], 1));
    }

    /**
     * Return the actual size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryActualSize(): int
    {
        if (!isset($this->Entries[$this->Cursor])) {
            return 0;
        }
        return $this->Entries[$this->Cursor]['Zf'] !== null ? \strlen($this->zisofs()) : $this->Entries[$this->Cursor]['Length'];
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
     * @return false ISO 9660 doesn't use encryption.
     */
    public function EntryIsEncrypted(): bool
    {
        return false;
    }

    /**
     * Return the reported internal CRC hash for the entry, if it exists.
     *
     * @return string Empty because ISO 9660 doesn't provide CRCs.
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
     * Reads some of a file's content from its extents.
     *
     * @param array $Extents The extents (each a block and a length).
     * @param int $Want How much to read.
     * @return string
     */
    private function readExtents(array $Extents, int $Want): string
    {
        $Out = '';
        foreach ($Extents as $Extent) {
            $Need = $Want - \strlen($Out);
            if ($Need <= 0) {
                break;
            }
            $Out .= $this->read($Extent[0], \min($Extent[1], $Need));
        }
        return $Out;
    }

    /**
     * Decompresses the current entry, which is a zisofs file (a header, a table
     * of where each block begins, and then each block, which is zlib data, or
     * nothing when the block is all zeroes).
     *
     * @return string The content (what could be decompressed, when the file is damaged).
     */
    private function zisofs(): string
    {
        if ($this->Decoded !== null && $this->Decoded[0] === $this->Cursor) {
            return $this->Decoded[1];
        }
        $E = $this->Entries[$this->Cursor];
        $Raw = $this->readExtents($E['Extents'], \PHP_INT_MAX);
        $Out = $this->zisofsDecode($Raw, $E['Length']);
        $this->Decoded = [$this->Cursor, $Out];
        return $Out;
    }

    /**
     * Decompresses zisofs data.
     *
     * @param string $Raw The file as it's stored on the disc.
     * @param int $Limit The most to decompress.
     * @return string
     */
    private function zisofsDecode(string $Raw, int $Limit): string
    {
        /** Not really zisofs (the entry which says it is doesn't have the header): It's exposed as it is. */
        if (\substr($Raw, 0, 8) !== self::ZISOFS_MAGIC || \strlen($Raw) < 16) {
            return \substr($Raw, 0, $Limit);
        }
        if (!\function_exists('gzuncompress')) {
            $this->Truncated = true;
            return '';
        }
        $Size = self::u32($Raw, 8);
        $HeaderSize = \ord($Raw[12]) << 2;
        $BlockBits = \ord($Raw[13]);
        if ($HeaderSize < 16 || $BlockBits < 10 || $BlockBits > 24) {
            $this->Truncated = true;
            return '';
        }
        $BlockSize = 1 << $BlockBits;
        $Target = \min($Size, $Limit);
        if ($Target < $Size) {
            $this->Truncated = true;
        }
        $Blocks = \intdiv($Target + $BlockSize - 1, $BlockSize);
        $Table = \substr($Raw, $HeaderSize, ($Blocks + 1) * 4);
        if (\strlen($Table) < ($Blocks + 1) * 4) {
            $this->Truncated = true;
            return '';
        }
        $Pointers = \unpack('V*', $Table);
        $Out = '';
        $RawLen = \strlen($Raw);
        \set_error_handler(function (): bool {
            return true;
        });
        for ($I = 0; $I < $Blocks; $I++) {
            $Start = $Pointers[$I + 1];
            $End = $Pointers[$I + 2];
            $Expect = (int)\min($BlockSize, $Size - $I * $BlockSize);
            if ($End < $Start || $End > $RawLen || $Start < $HeaderSize + ($Blocks + 1) * 4) {
                $this->Truncated = true;
                break;
            }
            if ($End === $Start) {
                /** A block which is all zeroes isn't stored at all. */
                $Out .= \str_repeat("\0", $Expect);
                continue;
            }
            $Block = \gzuncompress(\substr($Raw, $Start, $End - $Start), $Expect);
            if ($Block === false || \strlen($Block) !== $Expect) {
                $this->Truncated = true;
                if (\is_string($Block)) {
                    $Out .= $Block;
                }
                break;
            }
            $Out .= $Block;
        }
        \restore_error_handler();
        return \strlen($Out) > $Limit ? \substr($Out, 0, $Limit) : $Out;
    }

    /**
     * Works out how the sectors are laid out in an image.
     *
     * @param string $Data The image.
     * @return array|null The sector size and where the data is in each sector, or null if it isn't an image.
     */
    private static function layout(string $Data): ?array
    {
        foreach ([[2048, 0], [2352, 16], [2352, 24], [2336, 8]] as $Layout) {
            if (\substr($Data, 16 * $Layout[0] + $Layout[1], 6) === "\x01CD001") {
                return $Layout;
            }
        }
        return null;
    }

    /**
     * Reads data, starting at the beginning of a logical block.
     *
     * @param int $Block The block.
     * @param int $Length How much to read (less is returned if the image doesn't have that much).
     * @return string
     */
    private function read(int $Block, int $Length): string
    {
        if ($Block < 0 || $Length <= 0) {
            return '';
        }
        if ($this->SectorSize === self::BLOCK) {
            return \substr($this->D, $Block * self::BLOCK, $Length);
        }
        $Out = '';
        for ($Sector = $Block; \strlen($Out) < $Length; $Sector++) {
            $Piece = \substr($this->D, $Sector * $this->SectorSize + $this->DataOffset, \min(self::BLOCK, $Length - \strlen($Out)));
            $Out .= $Piece;
            if (\strlen($Piece) < self::BLOCK) {
                break;
            }
        }
        return $Out;
    }

    /**
     * Works out how many bytes (up to a certain number) the image has at a logical block onward.
     *
     * @param int $Block The block.
     * @param int $Size How many are wanted.
     * @return int
     */
    private function available(int $Block, int $Size): int
    {
        $Rest = $this->Len - $this->DataOffset - $Block * $this->SectorSize;
        if ($Block < 0 || $Rest <= 0) {
            return 0;
        }
        return (int)\min($Size, \intdiv($Rest, $this->SectorSize) * self::BLOCK + \min(self::BLOCK, $Rest % $this->SectorSize));
    }

    /**
     * Reads the volume descriptors, and walks the directory trees they lead to.
     *
     * @return void
     */
    private function parse(): void
    {
        $Trees = [];
        for ($Sector = 16; $Sector < 16 + 64; $Sector++) {
            $Descriptor = $this->read($Sector, self::BLOCK);
            if (\strlen($Descriptor) < 190 || \substr($Descriptor, 1, 5) !== 'CD001') {
                break;
            }
            $Type = \ord($Descriptor[0]);
            if ($Type === 255) {
                break;
            }
            if ($Type !== 1 && $Type !== 2) {
                continue;
            }
            if (self::u16($Descriptor, 128) !== self::BLOCK) {
                $this->Truncated = true;
                continue;
            }
            $Joliet = $Type === 2 && \in_array(\substr($Descriptor, 88, 3), ['%/@', '%/C', '%/E'], true);
            $Tree = ['Root' => \substr($Descriptor, 156, 34), 'Joliet' => $Joliet];
            if ($Joliet) {
                \array_unshift($Trees, $Tree);
            } else {
                $Trees[] = $Tree;
            }
        }
        if ($Trees === []) {
            $this->ErrorState = 2;
            return;
        }
        $Directories = 0;
        foreach ($Trees as $Tree) {
            $Root = $Tree['Root'];
            $Visited = [];
            $Stack = [[self::u32($Root, 2), self::u32($Root, 10), '', 0, $Tree['Joliet']]];
            $Skip = 0;
            $First = true;
            while ($Stack) {
                [$Lba, $Size, $Path, $Depth, $Joliet] = \array_pop($Stack);
                if (isset($Visited[$Lba])) {
                    continue;
                }
                $Visited[$Lba] = true;
                if (++$Directories > self::MAX_DIRECTORIES || $Size > self::MAX_DIRECTORY_SIZE) {
                    $this->Truncated = true;
                    continue;
                }
                $Dir = $this->read($Lba, $Size);
                if (\strlen($Dir) < $Size) {
                    $this->Truncated = true;
                }
                if ($this->walk($Dir, $Path, $Depth, $Joliet, $Stack, $Skip, $First) === false) {
                    return;
                }
                $First = false;
            }
        }
    }

    /**
     * Goes through the records of a directory.
     *
     * @param string $Dir The directory's content.
     * @param string $Path The path of the directory.
     * @param int $Depth How deep the directory is.
     * @param bool $Joliet Whether names are in the Joliet encoding.
     * @param array $Stack Where directories to be walked are added (passed by reference).
     * @param int $Skip How many bytes of each record's system use area to skip (for Rock Ridge).
     * @param bool $First Whether this is the root directory of a tree.
     * @return bool False when no more entries should be exposed.
     */
    private function walk(string $Dir, string $Path, int $Depth, bool $Joliet, array &$Stack, int &$Skip, bool $First): bool
    {
        $Len = \strlen($Dir);
        $Pending = null;
        for ($P = 0; $P + 34 <= $Len;) {
            $RecLen = \ord($Dir[$P]);
            if ($RecLen === 0) {
                /** Records don't straddle sectors; the rest of the sector is padding. */
                $P = ($P - $P % self::BLOCK) + self::BLOCK;
                continue;
            }
            if ($RecLen < 34 || $P + $RecLen > $Len) {
                $this->Truncated = true;
                return true;
            }
            $Record = \substr($Dir, $P, $RecLen);
            $P += $RecLen;
            $NameLen = \ord($Record[32]);
            if (33 + $NameLen > $RecLen) {
                $this->Truncated = true;
                continue;
            }
            $Raw = \substr($Record, 33, $NameLen);
            $Use = \substr($Record, 33 + $NameLen + ($NameLen & 1 ? 0 : 1));
            if ($Raw === "\0") {
                if ($First && !$Joliet && $Skip === 0 && \substr($Use, 0, 7) === "SP\x07\x01\xBE\xEF") {
                    $Skip = \ord($Use[6]);
                }
                $First = false;
                continue;
            }
            if ($Raw === "\1") {
                continue;
            }
            $Flags = \ord($Record[25]);
            $Lba = self::u32($Record, 2) + \ord($Record[1]);
            $Size = self::u32($Record, 10);

            /** Work out the name. */
            $Name = null;
            $Zf = null;
            if (!$Joliet && $Use !== '') {
                [$Name, $Zf] = $this->rockRidge(\substr($Use, $Skip));
            }
            if ($Name === null) {
                $Name = $Joliet ? self::ucs2($Raw) : $Raw;
                $Name = \preg_replace('~;\d*$~', '', $Name);
                if (!$Joliet) {
                    $Name = \rtrim($Name, '.');
                }
            }
            $Name = \preg_replace('~[\x00-\x1F/\\\\]~', '_', $Name);
            if ($Name === '' || $Name === '.' || $Name === '..') {
                $Name = '_' . $Name;
            }
            $Full = $Path === '' ? $Name : $Path . '/' . $Name;
            if (\strlen($Full) > 4096) {
                $this->Truncated = true;
                continue;
            }

            if ($Flags & 2) {
                if ($Depth + 1 > self::MAX_DEPTH) {
                    $this->Truncated = true;
                } else {
                    $Stack[] = [$Lba, $Size, $Full, $Depth + 1, $Joliet];
                }
                continue;
            }

            /** Files, which can be in several extents (each record but the last has the "multi-extent" flag). */
            if (\ord($Record[26]) !== 0 || \ord($Record[27]) !== 0) {
                /** Interleaved. */
                $this->Truncated = true;
                $Pending = null;
                continue;
            }
            if ($Pending === null) {
                $Pending = ['Name' => $Full, 'Extents' => [], 'Zf' => $Zf];
            }
            $Pending['Extents'][] = [$Lba, $Size];
            if ($Flags & 128) {
                if (\count($Pending['Extents']) > 4096) {
                    $this->Truncated = true;
                    $Pending = null;
                }
                continue;
            }
            $Done = $Pending;
            $Pending = null;
            if (!$this->add($Done)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Adds a file to the entries, as long as the limits allow.
     *
     * @param array $File The file (with Name and Extents).
     * @return bool False when no more should be added.
     */
    private function add(array $File): bool
    {
        $Zf = $File['Zf'];
        [$Length, $Kept, $Declared] = $this->measure($File['Extents'], $Zf);
        if ($Zf !== null) {
            /** What is exposed is the decompressed file, so that's what the limits apply to. */
            $Length = \min($Zf[1], $this->MaxEntrySize);
            if ($Zf[1] > $Length || ($Kept === [] && $Declared > 0)) {
                $this->Truncated = true;
            }
        } elseif ($Length < $Declared) {
            $this->Truncated = true;
        }

        /** (Empty files don't occupy any place, so for them, the name is what tells whether they've been seen.) */
        $Key = $Declared > 0 ? ($File['Extents'][0][0] . ':' . $Declared) : ('empty:' . $File['Name']);
        if (isset($this->Seen[$Key])) {
            /**
             * Already exposed, perhaps through a tree which doesn't say that the file is compressed (Joliet
             * doesn't). In that case, it's the decompressed file which should be exposed.
             */
            $Index = $this->Seen[$Key];
            $Entry = $this->Entries[$Index];
            if ($Zf !== null && $Entry['Zf'] === null && $this->Total - $Entry['Length'] + $Length <= $this->MaxTotalSize) {
                $this->Total += $Length - $Entry['Length'];
                $this->Entries[$Index] = ['Name' => $Entry['Name'], 'Extents' => $Kept, 'Length' => $Length, 'Zf' => $Zf];
            }
            return true;
        }
        if (\count($this->Entries) >= self::MAX_ENTRIES || $this->Total + $Length > $this->MaxTotalSize) {
            $this->Truncated = true;
            return false;
        }
        $this->Seen[$Key] = \count($this->Entries);
        $this->Total += $Length;
        $this->Entries[] = ['Name' => $File['Name'], 'Extents' => $Kept, 'Length' => $Length, 'Zf' => $Zf];
        return true;
    }

    /**
     * Works out how much of a file's extents are in the image (and within the limits).
     *
     * @param array $Extents The extents (each a block and a length).
     * @param array|null $Zf The zisofs information, if the file is a zisofs file.
     * @return array The length which can be read, the extents (cut down to that), and the length they declare.
     */
    private function measure(array $Extents, ?array $Zf): array
    {
        /** A zisofs file as it's stored can be a little more than it is decompressed (when it doesn't compress). */
        $Cap = $Zf !== null ? $this->MaxEntrySize + ($this->MaxEntrySize >> 3) + 1048576 : $this->MaxEntrySize;
        $Length = 0;
        $Kept = [];
        $Declared = 0;
        foreach ($Extents as $Extent) {
            $Declared += $Extent[1];
            $Room = \min($Cap - $Length, $Extent[1]);
            $Have = $Room > 0 ? $this->available($Extent[0], $Room) : 0;
            if ($Have > 0) {
                $Kept[] = [$Extent[0], $Have];
                $Length += $Have;
            }
        }
        return [$Length, $Kept, $Declared];
    }

    /**
     * Finds what's wanted from a Rock Ridge system use area (following continuation areas): the
     * name, and whether the file is a zisofs file.
     *
     * @param string $Use The system use area.
     * @return array The name (null if there isn't one), and the zisofs information (null if
     *      the file isn't one): the block size (as a number of bits) and the decompressed size.
     */
    private function rockRidge(string $Use): array
    {
        $Name = null;
        $Zf = null;
        for ($Continuations = 0; $Continuations < 4; $Continuations++) {
            $Next = null;
            for ($P = 0, $Len = \strlen($Use); $P + 4 <= $Len;) {
                $Size = \ord($Use[$P + 2]);
                if ($Size < 4 || $P + $Size > $Len) {
                    break;
                }
                $Sig = \substr($Use, $P, 2);
                if ($Sig === 'NM' && $Size >= 5) {
                    $Flags = \ord($Use[$P + 4]);
                    if (!($Flags & 6)) {
                        $Name = ($Name ?? '') . \substr($Use, $P + 5, $Size - 5);
                    }
                } elseif ($Sig === 'ZF' && $Size >= 16 && \substr($Use, $P + 4, 2) === 'pz') {
                    $Zf = [\ord($Use[$P + 7]), self::u32($Use, $P + 8)];
                } elseif ($Sig === 'CE' && $Size >= 28) {
                    $Next = [self::u32($Use, $P + 4), self::u32($Use, $P + 12), self::u32($Use, $P + 20)];
                } elseif ($Sig === 'ST') {
                    break;
                }
                $P += $Size;
            }
            if ($Next === null || $Next[1] + $Next[2] > self::BLOCK) {
                break;
            }
            $Use = \substr($this->read($Next[0], $Next[1] + $Next[2]), $Next[1], $Next[2]);
        }
        return [$Name === '' ? null : $Name, $Zf];
    }

    /**
     * Converts a UCS-2 (big-endian, as used by Joliet) string to UTF-8.
     *
     * @param string $In The string.
     * @return string
     */
    private static function ucs2(string $In): string
    {
        $Out = '';
        $Units = \unpack('n*', \substr($In, 0, \strlen($In) & ~1)) ?: [];
        for ($I = 1, $N = \count($Units); $I <= $N; $I++) {
            $C = $Units[$I];
            if ($C >= 0xD800 && $C < 0xDC00 && $I < $N && $Units[$I + 1] >= 0xDC00 && $Units[$I + 1] < 0xE000) {
                $C = 0x10000 + (($C - 0xD800) << 10) + ($Units[++$I] - 0xDC00);
            } elseif ($C >= 0xD800 && $C < 0xE000) {
                $C = 0xFFFD;
            }
            if ($C < 0x80) {
                $Out .= \chr($C);
            } elseif ($C < 0x800) {
                $Out .= \chr(0xC0 | ($C >> 6)) . \chr(0x80 | ($C & 0x3F));
            } elseif ($C < 0x10000) {
                $Out .= \chr(0xE0 | ($C >> 12)) . \chr(0x80 | (($C >> 6) & 0x3F)) . \chr(0x80 | ($C & 0x3F));
            } else {
                $Out .= \chr(0xF0 | ($C >> 18)) . \chr(0x80 | (($C >> 12) & 0x3F)) . \chr(0x80 | (($C >> 6) & 0x3F)) . \chr(0x80 | ($C & 0x3F));
            }
        }
        return $Out;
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
     * Reads a little-endian unsigned 32-bit integer (the first half of the
     * "both-endian" fields used by ISO 9660).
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
