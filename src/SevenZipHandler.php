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
 * This file: 7z archive handler (last modified: 2026.11.29).
 */

namespace phpMussel\Core;

/**
 * Reads 7z archives, without needing any extension or external program.
 *
 * Supported: archives with plain or compressed headers; the Copy, LZMA, LZMA2,
 * Deflate and BZip2 coders; the x86, ARM, ARM Thumb, ARM64, PowerPC and SPARC BCJ
 * filters and the Delta filter, in any combination (solid archives included).
 *
 * Not supported (the archive is still read, but the contents of folders which
 * need these can't be exposed, which is reported through the "Truncated"
 * property): the PPMd, Deflate64 and BCJ2 coders, and the IA-64 and
 * RISC-V filters. Encrypted contents can't be read either (but are reported
 * as encrypted).
 *
 * Anything which the archive declares is treated as untrustworthy: sizes are
 * never used to allocate anything, counts are limited, decoding is limited by
 * the total and per-entry size limits (and by a time budget), and anything
 * which doesn't make sense stops the reading of the archive without throwing.
 *
 * @link https://github.com/ip7z/7zip/blob/main/DOC/7zFormat.txt
 * @link https://github.com/ip7z/7zip/blob/main/DOC/Methods.txt
 */
class SevenZipHandler extends ArchiveHandler
{
    /** The magic number identifying a 7z archive. */
    public const SIGNATURE = "7z\xBC\xAF\x27\x1C";

    /** The default maximum size of any one exposed entry. */
    public const DEFAULT_MAX_ENTRY_SIZE = 33554432;

    /** The default maximum combined size of all exposed entries. */
    public const DEFAULT_MAX_TOTAL_SIZE = 134217728;

    /** The most files, folders, pack streams, or coders in a folder that will be considered. */
    private const MAX_FILES = 100000;
    private const MAX_FOLDERS = 100000;
    private const MAX_CODERS = 32;

    /** How many layers of encoded headers will be followed. */
    private const MAX_HEADER_LAYERS = 4;

    /** What to use as the time budget (in seconds) when PHP doesn't limit execution time. */
    private const DEFAULT_TIME_BUDGET = 30.0;

    /** The property IDs. */
    private const ID_END = 0x00;
    private const ID_HEADER = 0x01;
    private const ID_ARCHIVE_PROPERTIES = 0x02;
    private const ID_ADDITIONAL_STREAMS_INFO = 0x03;
    private const ID_MAIN_STREAMS_INFO = 0x04;
    private const ID_FILES_INFO = 0x05;
    private const ID_PACK_INFO = 0x06;
    private const ID_UNPACK_INFO = 0x07;
    private const ID_SUBSTREAMS_INFO = 0x08;
    private const ID_SIZE = 0x09;
    private const ID_CRC = 0x0A;
    private const ID_FOLDER = 0x0B;
    private const ID_CODERS_UNPACK_SIZE = 0x0C;
    private const ID_NUM_UNPACK_STREAM = 0x0D;
    private const ID_EMPTY_STREAM = 0x0E;
    private const ID_EMPTY_FILE = 0x0F;
    private const ID_ANTI = 0x10;
    private const ID_NAME = 0x11;
    private const ID_ENCODED_HEADER = 0x17;

    /** @var array The files (each with Name, Dir, Folder, Offset, Size and CRC). */
    private $Files = [];

    /** @var array The folders (each as returned by the streams info parser, plus where its packed streams are). */
    private $Folders = [];

    /** @var int The entry pointer. */
    private $Cursor = -1;

    /** @var array|null The current entry, once it's been worked out. */
    private $Current = null;

    /** @var array|null The decoded folder currently being read from. */
    private $Cache = null;

    /** @var bool Whether the archive's header is encrypted. */
    private $Encrypted = false;

    /** @var int Running total of decoded data. */
    private $Total = 0;

    /** @var int The maximum size of any one exposed entry. */
    private $MaxEntrySize = self::DEFAULT_MAX_ENTRY_SIZE;

    /** @var int The maximum combined size of all decoded data. */
    private $MaxTotalSize = self::DEFAULT_MAX_TOTAL_SIZE;

    /** @var float How much time (in seconds) is left for decoding. */
    private $TimeLeft = 0.0;

    /** @var string The archive. */
    private $D = '';

    /**
     * Construct the object.
     *
     * @param string $Data The content of the archive.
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
        if (\substr($Data, 0, 6) !== self::SIGNATURE || \strlen($Data) < 32) {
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
        try {
            $this->parse();
        } catch (\RuntimeException $Error) {
            /** The archive couldn't be read as far as we needed to. Whatever couldn't be read, couldn't be scanned. */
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
        $Data = $this->load()['Data'];
        return $Bytes > -1 ? \substr($Data, 0, $Bytes) : $Data;
    }

    /**
     * Return the compressed size of the entry at the current entry pointer.
     *
     * @return int Unknown for individual entries in 7z archives (they're solid), so the size of the content.
     */
    public function EntryCompressedSize(): int
    {
        return \strlen($this->load()['Data']);
    }

    /**
     * Return the actual size of the entry at the current entry pointer.
     *
     * @return int
     */
    public function EntryActualSize(): int
    {
        return \strlen($this->load()['Data']);
    }

    /**
     * Return whether the entry at the current entry pointer is a directory.
     *
     * @return bool
     */
    public function EntryIsDirectory(): bool
    {
        return $this->Files[$this->Cursor]['Dir'] ?? false;
    }

    /**
     * Return whether the entry at the current entry pointer is encrypted (or,
     * if there isn't a current entry, whether the archive's header is).
     *
     * @return bool
     */
    public function EntryIsEncrypted(): bool
    {
        if (!isset($this->Files[$this->Cursor])) {
            return $this->Encrypted;
        }
        return $this->load()['Encrypted'];
    }

    /**
     * Return the reported internal CRC hash for the entry, if it exists.
     *
     * @return string Empty if the archive doesn't have one, or if the content isn't complete.
     */
    public function EntryCRC(): string
    {
        return $this->load()['CRC'];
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
     * Works out the content (and other details) of the current entry.
     *
     * @return array
     */
    private function load(): array
    {
        if ($this->Current !== null) {
            return $this->Current;
        }
        $this->Current = ['Data' => '', 'Encrypted' => false, 'CRC' => ''];
        $File = $this->Files[$this->Cursor] ?? null;
        if ($File === null || $File['Dir'] || $File['Folder'] < 0) {
            return $this->Current;
        }
        $Folder = $this->folderData($File['Folder']);
        if ($Folder['Encrypted']) {
            $this->Current['Encrypted'] = true;
            return $this->Current;
        }
        $Size = $File['Size'];
        if ($Size > $this->MaxEntrySize) {
            $Size = $this->MaxEntrySize;
            $this->Truncated = true;
        }
        $Data = (string)\substr($Folder['Data'], $File['Offset'], $Size);
        if (\strlen($Data) < $File['Size'] && !$Folder['Unsupported']) {
            $this->Truncated = true;
        }
        $this->Current['Data'] = $Data;
        if ($File['CRC'] !== null && \strlen($Data) === $File['Size']) {
            $this->Current['CRC'] = \dechex($File['CRC']);
        }
        return $this->Current;
    }

    /**
     * Gets the decoded content of a folder (decoding it if it isn't what's currently cached).
     *
     * @param int $Index The folder's index.
     * @return array The folder's Data, and whether it's Encrypted or Unsupported.
     */
    private function folderData(int $Index): array
    {
        if ($this->Cache !== null && $this->Cache['Index'] === $Index) {
            return $this->Cache;
        }
        $this->Cache = ['Index' => $Index, 'Data' => '', 'Encrypted' => false, 'Unsupported' => false];
        $Folder = $this->Folders[$Index] ?? null;
        if ($Folder === null) {
            return $this->Cache;
        }
        $Cap = \min($Folder['Size'], $this->MaxTotalSize - $this->Total);
        if ($Cap < $Folder['Size']) {
            $this->Truncated = true;
        }
        if ($Cap > 0) {
            $Data = $this->decodeFolder($Folder, $Cap, $this->Cache['Encrypted'], $this->Cache['Unsupported']);
            $this->Total += \strlen($Data);
            $this->Cache['Data'] = $Data;
        }
        if ($this->Cache['Unsupported']) {
            $this->Truncated = true;
        }
        return $this->Cache;
    }

    /**
     * Reads a 7z number (a variable length integer).
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @return int
     */
    private static function num(string $H, int &$P): int
    {
        if ($P >= \strlen($H)) {
            throw new \RuntimeException('End of header.');
        }
        $First = \ord($H[$P++]);
        $Mask = 0x80;
        $Value = 0;
        for ($I = 0; $I < 8; $I++) {
            if (($First & $Mask) === 0) {
                $Value |= ($First & ($Mask - 1)) << (8 * $I);
                break;
            }
            if ($P >= \strlen($H)) {
                throw new \RuntimeException('End of header.');
            }
            $Value |= \ord($H[$P++]) << (8 * $I);
            $Mask >>= 1;
        }
        if ($Value < 0) {
            throw new \RuntimeException('Number too large.');
        }
        return $Value;
    }

    /**
     * Reads a number that's a count of things which each take up at least one byte (or bit) in the header.
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @param int $Max The most that's acceptable.
     * @return int
     */
    private static function count(string $H, int &$P, int $Max): int
    {
        $N = self::num($H, $P);
        if ($N > $Max) {
            throw new \RuntimeException('Count too large.');
        }
        return $N;
    }

    /**
     * Reads a byte.
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @return int
     */
    private static function byte(string $H, int &$P): int
    {
        if ($P >= \strlen($H)) {
            throw new \RuntimeException('End of header.');
        }
        return \ord($H[$P++]);
    }

    /**
     * Reads a little-endian unsigned 32-bit integer.
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @return int
     */
    private static function u32(string $H, int &$P): int
    {
        if ($P + 4 > \strlen($H)) {
            throw new \RuntimeException('End of header.');
        }
        $P += 4;
        return \unpack('V', $H, $P - 4)[1];
    }

    /**
     * Reads a vector of booleans.
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @param int $N How many.
     * @return bool[]
     */
    private static function bits(string $H, int &$P, int $N): array
    {
        $Out = [];
        $Byte = 0;
        for ($I = 0; $I < $N; $I++) {
            if (($I & 7) === 0) {
                $Byte = self::byte($H, $P);
            }
            $Out[] = ($Byte & (0x80 >> ($I & 7))) !== 0;
        }
        return $Out;
    }

    /**
     * Reads a vector of optional CRCs.
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @param int $N How many.
     * @return array<int|null>
     */
    private static function digests(string $H, int &$P, int $N): array
    {
        $Defined = self::byte($H, $P) === 0 ? self::bits($H, $P, $N) : \array_fill(0, $N, true);
        $Out = [];
        foreach ($Defined as $Is) {
            $Out[] = $Is ? self::u32($H, $P) : null;
        }
        return $Out;
    }

    /**
     * Reads a streams info structure (which describes packed streams, how they
     * decode to folders, and how folders divide into files).
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @return array The pack streams ("Packs", each with an Offset and Size) and the folders.
     */
    private function streamsInfo(string $H, int &$P): array
    {
        $Packs = [];
        $Folders = [];
        $Len = \strlen($H);
        while (($Id = self::num($H, $P)) !== self::ID_END) {
            if ($Id === self::ID_PACK_INFO) {
                $Offset = 32 + self::num($H, $P);
                $N = self::count($H, $P, $Len);
                while (($Sub = self::num($H, $P)) !== self::ID_END) {
                    if ($Sub === self::ID_SIZE) {
                        for ($I = 0; $I < $N; $I++) {
                            $Size = self::num($H, $P);
                            $Packs[] = ['Offset' => $Offset, 'Size' => $Size];
                            $Offset += $Size;
                            if ($Offset < 0) {
                                throw new \RuntimeException('Bad size.');
                            }
                        }
                    } elseif ($Sub === self::ID_CRC) {
                        self::digests($H, $P, $N);
                    } else {
                        throw new \RuntimeException('Unexpected property.');
                    }
                }
            } elseif ($Id === self::ID_UNPACK_INFO) {
                $Folders = $this->unpackInfo($H, $P);
            } elseif ($Id === self::ID_SUBSTREAMS_INFO) {
                $this->subStreamsInfo($H, $P, $Folders);
            } else {
                throw new \RuntimeException('Unexpected property.');
            }
        }

        /** Work out which pack streams belong to which folder. */
        $Next = 0;
        foreach ($Folders as &$Folder) {
            $Folder['Packs'] = [];
            foreach ($Folder['Packed'] as $Ignored) {
                if (!isset($Packs[$Next])) {
                    throw new \RuntimeException('Missing pack stream.');
                }
                $Folder['Packs'][] = $Packs[$Next++];
            }
        }
        unset($Folder);
        return $Folders;
    }

    /**
     * Reads the unpack info part of a streams info structure (the folders and their coders).
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @return array The folders.
     */
    private function unpackInfo(string $H, int &$P): array
    {
        if (self::num($H, $P) !== self::ID_FOLDER) {
            throw new \RuntimeException('Expected folders.');
        }
        $N = self::count($H, $P, \min(self::MAX_FOLDERS, \strlen($H)));
        if (self::byte($H, $P) !== 0) {
            throw new \RuntimeException('External folder data isn\'t supported.');
        }
        $Folders = [];
        for ($F = 0; $F < $N; $F++) {
            $NumCoders = self::count($H, $P, self::MAX_CODERS);
            if ($NumCoders < 1) {
                throw new \RuntimeException('No coders.');
            }
            $Coders = [];
            $TotalIn = 0;
            $TotalOut = 0;
            for ($C = 0; $C < $NumCoders; $C++) {
                $Flags = self::byte($H, $P);
                $IdSize = $Flags & 0x0F;
                if (($Flags & 0x80) !== 0 || $P + $IdSize > \strlen($H)) {
                    throw new \RuntimeException('Unsupported coder.');
                }
                $Id = \bin2hex(\substr($H, $P, $IdSize));
                $P += $IdSize;
                $In = 1;
                $Out = 1;
                if (($Flags & 0x10) !== 0) {
                    $In = self::count($H, $P, self::MAX_CODERS);
                    $Out = self::count($H, $P, self::MAX_CODERS);
                }
                $Props = '';
                if (($Flags & 0x20) !== 0) {
                    $PropSize = self::count($H, $P, \strlen($H) - $P);
                    $Props = \substr($H, $P, $PropSize);
                    $P += $PropSize;
                }
                $Coders[] = ['Id' => $Id, 'In' => $In, 'Out' => $Out, 'Props' => $Props, 'InStart' => $TotalIn, 'OutStart' => $TotalOut];
                $TotalIn += $In;
                $TotalOut += $Out;
            }
            if ($TotalOut < 1 || $TotalOut > self::MAX_CODERS * self::MAX_CODERS) {
                throw new \RuntimeException('Bad coders.');
            }
            $Bind = [];
            for ($B = 0; $B < $TotalOut - 1; $B++) {
                $InIndex = self::num($H, $P);
                $OutIndex = self::num($H, $P);
                if ($InIndex >= $TotalIn || $OutIndex >= $TotalOut) {
                    throw new \RuntimeException('Bad bind pair.');
                }
                $Bind[$InIndex] = $OutIndex;
            }
            $NumPacked = $TotalIn - ($TotalOut - 1);
            if ($NumPacked < 1) {
                throw new \RuntimeException('Bad packed streams.');
            }
            $Packed = [];
            if ($NumPacked === 1) {
                for ($I = 0; $I < $TotalIn; $I++) {
                    if (!isset($Bind[$I])) {
                        $Packed[] = $I;
                        break;
                    }
                }
            } else {
                for ($I = 0; $I < $NumPacked; $I++) {
                    $Packed[] = self::num($H, $P);
                }
            }
            if (\count($Packed) !== $NumPacked) {
                throw new \RuntimeException('Bad packed streams.');
            }
            $Folders[] = [
                'Coders' => $Coders,
                'Bind' => $Bind,
                'Packed' => $Packed,
                'TotalOut' => $TotalOut,
                'Sizes' => [],
                'Size' => 0,
                'CRC' => null,
                'NumStreams' => 1,
                'SubSizes' => [],
                'SubCRCs' => []
            ];
        }
        if (self::num($H, $P) !== self::ID_CODERS_UNPACK_SIZE) {
            throw new \RuntimeException('Expected sizes.');
        }
        foreach ($Folders as &$Folder) {
            for ($I = 0; $I < $Folder['TotalOut']; $I++) {
                $Folder['Sizes'][] = self::num($H, $P);
            }

            /** The folder's final output is the one that isn't bound to any coder's input. */
            $Bound = \array_flip($Folder['Bind']);
            $Folder['Main'] = -1;
            for ($I = 0; $I < $Folder['TotalOut']; $I++) {
                if (!isset($Bound[$I])) {
                    $Folder['Main'] = $I;
                    break;
                }
            }
            if ($Folder['Main'] < 0) {
                throw new \RuntimeException('No main stream.');
            }
            $Folder['Size'] = $Folder['Sizes'][$Folder['Main']];
            $Folder['SubSizes'] = [$Folder['Size']];
            $Folder['SubCRCs'] = [null];
        }
        unset($Folder);
        while (($Id = self::num($H, $P)) !== self::ID_END) {
            if ($Id !== self::ID_CRC) {
                throw new \RuntimeException('Unexpected property.');
            }
            foreach (self::digests($H, $P, $N) as $F => $CRC) {
                $Folders[$F]['CRC'] = $CRC;
                $Folders[$F]['SubCRCs'] = [$CRC];
            }
        }
        return $Folders;
    }

    /**
     * Reads the substreams info part of a streams info structure (how folders divide into files).
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @param array $Folders The folders (updated).
     * @return void
     */
    private function subStreamsInfo(string $H, int &$P, array &$Folders): void
    {
        $Len = \strlen($H);
        $Id = self::num($H, $P);
        if ($Id === self::ID_NUM_UNPACK_STREAM) {
            $Sum = 0;
            foreach ($Folders as &$Folder) {
                $Folder['NumStreams'] = self::count($H, $P, self::MAX_FILES);
                $Sum += $Folder['NumStreams'];
                if ($Sum > self::MAX_FILES) {
                    throw new \RuntimeException('Too many files.');
                }
            }
            unset($Folder);
            $Id = self::num($H, $P);
        }
        foreach ($Folders as &$Folder) {
            $Folder['SubSizes'] = [];
            $N = $Folder['NumStreams'];
            if ($N === 0) {
                continue;
            }
            $Used = 0;
            if ($Id === self::ID_SIZE) {
                for ($I = 1; $I < $N; $I++) {
                    $Size = self::num($H, $P);
                    $Folder['SubSizes'][] = $Size;
                    $Used += $Size;
                }
            }
            if ($Id !== self::ID_SIZE && $N > 1) {
                throw new \RuntimeException('Missing sizes.');
            }
            if ($Used > $Folder['Size']) {
                throw new \RuntimeException('Bad sizes.');
            }
            $Folder['SubSizes'][] = $Folder['Size'] - $Used;
            $Folder['SubCRCs'] = \array_fill(0, $N, null);
            if ($N === 1) {
                $Folder['SubCRCs'][0] = $Folder['CRC'];
            }
        }
        unset($Folder);
        if ($Id === self::ID_SIZE) {
            $Id = self::num($H, $P);
        }
        $Needed = 0;
        foreach ($Folders as $Folder) {
            if ($Folder['NumStreams'] !== 1 || $Folder['CRC'] === null) {
                $Needed += $Folder['NumStreams'];
            }
        }
        while ($Id !== self::ID_END) {
            if ($Id === self::ID_CRC) {
                $CRCs = self::digests($H, $P, $Needed);
                $K = 0;
                foreach ($Folders as &$Folder) {
                    if ($Folder['NumStreams'] === 1 && $Folder['CRC'] !== null) {
                        continue;
                    }
                    for ($I = 0; $I < $Folder['NumStreams']; $I++) {
                        $Folder['SubCRCs'][$I] = $CRCs[$K++] ?? null;
                    }
                }
                unset($Folder);
            } else {
                $Size = self::num($H, $P);
                if ($Size > $Len - $P) {
                    throw new \RuntimeException('Bad property.');
                }
                $P += $Size;
            }
            $Id = self::num($H, $P);
        }
    }

    /**
     * Parses the archive.
     *
     * @return void
     */
    private function parse(): void
    {
        $Offset = \unpack('P', $this->D, 12)[1];
        $Size = \unpack('P', $this->D, 20)[1];
        if ($Size === 0) {
            return;
        }
        if ($Offset < 0 || $Size < 0 || $Offset > \strlen($this->D) - 32 || $Size > \strlen($this->D) - 32 - $Offset) {
            throw new \RuntimeException('Bad header location.');
        }
        $H = \substr($this->D, 32 + $Offset, $Size);
        for ($Layer = 0; $Layer < self::MAX_HEADER_LAYERS; $Layer++) {
            $P = 0;
            $Id = self::num($H, $P);
            if ($Id === self::ID_HEADER) {
                $this->header($H, $P);
                return;
            }
            if ($Id !== self::ID_ENCODED_HEADER) {
                throw new \RuntimeException('Unexpected header.');
            }
            $Folders = $this->streamsInfo($H, $P);
            if (!isset($Folders[0])) {
                throw new \RuntimeException('No header folder.');
            }
            $Encrypted = false;
            $Unsupported = false;
            $H = $this->decodeFolder($Folders[0], \min($Folders[0]['Size'], $this->MaxEntrySize), $Encrypted, $Unsupported);
            if ($Encrypted) {
                $this->Encrypted = true;
                return;
            }
            if ($Unsupported || \strlen($H) < $Folders[0]['Size']) {
                throw new \RuntimeException('Header can\'t be decoded.');
            }
        }
        throw new \RuntimeException('Too many header layers.');
    }

    /**
     * Reads the header proper.
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @return void
     */
    private function header(string $H, int &$P): void
    {
        $Len = \strlen($H);
        $Id = self::num($H, $P);
        if ($Id === self::ID_ARCHIVE_PROPERTIES) {
            while (self::num($H, $P) !== self::ID_END) {
                $Size = self::num($H, $P);
                if ($Size > $Len - $P) {
                    throw new \RuntimeException('Bad property.');
                }
                $P += $Size;
            }
            $Id = self::num($H, $P);
        }
        if ($Id === self::ID_ADDITIONAL_STREAMS_INFO) {
            $this->streamsInfo($H, $P);
            $Id = self::num($H, $P);
        }
        if ($Id === self::ID_MAIN_STREAMS_INFO) {
            $this->Folders = $this->streamsInfo($H, $P);
            $Id = self::num($H, $P);
        }
        if ($Id === self::ID_FILES_INFO) {
            $this->filesInfo($H, $P);
        }
    }

    /**
     * Reads the files info part of the header.
     *
     * @param string $H The header.
     * @param int $P Where to read from (moved ahead).
     * @return void
     */
    private function filesInfo(string $H, int &$P): void
    {
        $Len = \strlen($H);
        $N = self::count($H, $P, self::MAX_FILES);
        $EmptyStream = \array_fill(0, $N, false);
        $EmptyFile = [];
        $Anti = [];
        $Names = [];
        $NumEmpty = 0;
        while (($Type = self::num($H, $P)) !== self::ID_END) {
            $Size = self::num($H, $P);
            if ($Size > $Len - $P) {
                throw new \RuntimeException('Bad property.');
            }
            $End = $P + $Size;
            if ($Type === self::ID_EMPTY_STREAM) {
                $EmptyStream = self::bits($H, $P, $N);
                $NumEmpty = \count(\array_filter($EmptyStream));
            } elseif ($Type === self::ID_EMPTY_FILE) {
                $EmptyFile = self::bits($H, $P, $NumEmpty);
            } elseif ($Type === self::ID_ANTI) {
                $Anti = self::bits($H, $P, $NumEmpty);
            } elseif ($Type === self::ID_NAME) {
                if (self::byte($H, $P) !== 0) {
                    throw new \RuntimeException('External names aren\'t supported.');
                }
                $Names = self::names(\substr($H, $P, $End - $P), $N);
            }
            $P = $End;
        }

        /** Match files up with the data they've been given. */
        $Streams = [];
        foreach ($this->Folders as $Index => $Folder) {
            $Position = 0;
            for ($I = 0; $I < $Folder['NumStreams']; $I++) {
                $Streams[] = [
                    $Index,
                    $Position,
                    $Folder['SubSizes'][$I] ?? 0,
                    $Folder['SubCRCs'][$I] ?? null
                ];
                $Position += $Folder['SubSizes'][$I] ?? 0;
            }
        }
        $Next = 0;
        $Empty = 0;
        for ($I = 0; $I < $N; $I++) {
            $File = ['Name' => $Names[$I] ?? '', 'Dir' => false, 'Folder' => -1, 'Offset' => 0, 'Size' => 0, 'CRC' => null];
            if ($EmptyStream[$I]) {
                $File['Dir'] = empty($EmptyFile[$Empty]) || !empty($Anti[$Empty]);
                $Empty++;
            } elseif (isset($Streams[$Next])) {
                [$File['Folder'], $File['Offset'], $File['Size'], $File['CRC']] = $Streams[$Next++];
            } else {
                throw new \RuntimeException('Files without data.');
            }
            $this->Files[] = $File;
        }
    }

    /**
     * Reads the file names (UTF-16LE, each terminated by a null character) and converts them to UTF-8.
     *
     * @param string $Raw The names.
     * @param int $N How many.
     * @return string[]
     */
    private static function names(string $Raw, int $N): array
    {
        $Names = [];
        $Len = \strlen($Raw);
        $Start = 0;
        while (\count($Names) < $N && $Start < $Len) {
            $End = $Start;
            while ($End + 1 < $Len && ($Raw[$End] !== "\0" || $Raw[$End + 1] !== "\0")) {
                $End += 2;
            }
            $Units = $End > $Start ? \unpack('v*', \substr($Raw, $Start, $End - $Start)) : [];
            $Name = '';
            $Count = \count($Units);
            for ($I = 1; $I <= $Count; $I++) {
                $Unit = $Units[$I];
                if ($Unit >= 0xD800 && $Unit < 0xDC00 && $I < $Count && $Units[$I + 1] >= 0xDC00 && $Units[$I + 1] < 0xE000) {
                    $Unit = 0x10000 + (($Unit - 0xD800) << 10) + ($Units[++$I] - 0xDC00);
                } elseif ($Unit >= 0xD800 && $Unit < 0xE000) {
                    $Unit = 0xFFFD;
                }
                if ($Unit < 0x80) {
                    $Name .= \chr($Unit);
                } elseif ($Unit < 0x800) {
                    $Name .= \chr(0xC0 | ($Unit >> 6)) . \chr(0x80 | ($Unit & 0x3F));
                } elseif ($Unit < 0x10000) {
                    $Name .= \chr(0xE0 | ($Unit >> 12)) . \chr(0x80 | (($Unit >> 6) & 0x3F)) . \chr(0x80 | ($Unit & 0x3F));
                } else {
                    $Name .= \chr(0xF0 | ($Unit >> 18)) . \chr(0x80 | (($Unit >> 12) & 0x3F)) . \chr(0x80 | (($Unit >> 6) & 0x3F)) . \chr(0x80 | ($Unit & 0x3F));
                }
            }
            $Names[] = $Name;
            $Start = $End + 2;
        }
        return $Names;
    }

    /**
     * Decodes a folder.
     *
     * @param array $Folder The folder.
     * @param int $Cap The most that should be decoded.
     * @param bool $Encrypted Set to true when the folder is encrypted.
     * @param bool $Unsupported Set to true when the folder needs something that isn't supported.
     * @return string The decoded data (as much of it as could be, within the limits).
     */
    private function decodeFolder(array $Folder, int $Cap, bool &$Encrypted, bool &$Unsupported): string
    {
        if ($this->TimeLeft <= 0.0) {
            $this->Truncated = true;
            return '';
        }
        $Started = \microtime(true);
        try {
            $Out = $this->resolve($Folder, $Folder['Main'], $Cap, $Started + $this->TimeLeft, 0, $Encrypted, $Unsupported);
        } catch (\RuntimeException $Error) {
            $Unsupported = true;
            $Out = '';
        }
        $this->TimeLeft -= \microtime(true) - $Started;
        return \substr($Out, 0, $Cap);
    }

    /**
     * Works out one of a folder's output streams (by decoding whatever feeds it, and then decoding that).
     *
     * @param array $Folder The folder.
     * @param int $OutIndex Which output stream.
     * @param int $Cap The most that should be decoded.
     * @param float $Deadline When to stop decoding.
     * @param int $Depth How far down the chain of coders we are.
     * @param bool $Encrypted Set to true when the folder is encrypted.
     * @param bool $Unsupported Set to true when the folder needs something that isn't supported.
     * @return string
     */
    private function resolve(array $Folder, int $OutIndex, int $Cap, float $Deadline, int $Depth, bool &$Encrypted, bool &$Unsupported): string
    {
        if ($Depth > self::MAX_CODERS) {
            throw new \RuntimeException('Coders go too deep.');
        }
        $Coder = null;
        foreach ($Folder['Coders'] as $Candidate) {
            if ($OutIndex >= $Candidate['OutStart'] && $OutIndex < $Candidate['OutStart'] + $Candidate['Out']) {
                $Coder = $Candidate;
                break;
            }
        }
        if ($Coder === null || $Coder['In'] !== 1 || $Coder['Out'] !== 1) {
            /** Coders with more than one input or output (BCJ2, for example) aren't supported. */
            $Unsupported = true;
            return '';
        }
        if ($Coder['Id'] === '06f10701') {
            $Encrypted = true;
            return '';
        }
        $InIndex = $Coder['InStart'];
        if (isset($Folder['Bind'][$InIndex])) {
            $In = $this->resolve($Folder, $Folder['Bind'][$InIndex], $Cap, $Deadline, $Depth + 1, $Encrypted, $Unsupported);
            if ($Encrypted || $Unsupported) {
                return '';
            }
        } else {
            $Pack = $Folder['Packs'][\array_search($InIndex, $Folder['Packed'], true)] ?? null;
            if ($Pack === null || $Pack['Offset'] > \strlen($this->D)) {
                throw new \RuntimeException('Missing packed stream.');
            }
            $In = \substr($this->D, $Pack['Offset'], $Pack['Size']);
        }
        $Size = $Folder['Sizes'][$OutIndex] ?? 0;
        $Want = \min($Size, $Cap);
        $Props = $Coder['Props'];
        switch ($Coder['Id']) {
            case '00':
                $Out = \substr($In, 0, $Want);
                break;
            case '030101':
                $Out = $this->lzma($In, $Props, $Size, $Want, $Deadline, false);
                break;
            case '21':
                $Out = $this->lzma($In, $Props, $Size, $Want, $Deadline, true);
                break;
            case '040108':
                $Out = self::inflate($In, $Want);
                break;
            case '040202':
                $Out = $this->bzip2($In, $Want, $Deadline);
                break;
            case '03':
                $Out = CodecFilters::delta(\substr($In, 0, $Want), \ord($Props[0] ?? "\0") + 1);
                break;
            case '04':
            case '03030103':
                $Out = CodecFilters::x86(\substr($In, 0, $Want));
                break;
            case '05':
            case '03030205':
                $Out = CodecFilters::powerPc(\substr($In, 0, $Want));
                break;
            case '07':
            case '03030501':
                $Out = CodecFilters::arm(\substr($In, 0, $Want));
                break;
            case '08':
            case '03030701':
                $Out = CodecFilters::armThumb(\substr($In, 0, $Want));
                break;
            case '09':
            case '03030805':
                $Out = CodecFilters::sparc(\substr($In, 0, $Want));
                break;
            case '0a':
                $Out = CodecFilters::arm64(\substr($In, 0, $Want));
                break;
            default:
                $Unsupported = true;
                return '';
        }
        return $Out;
    }

    /**
     * Decodes LZMA or LZMA2 data.
     *
     * @param string $In The compressed data.
     * @param string $Props The coder's properties.
     * @param int $Size The size the output should be.
     * @param int $Want The most that should be decoded.
     * @param float $Deadline When to stop decoding.
     * @param bool $Two True for LZMA2; false for LZMA.
     * @return string
     */
    private function lzma(string $In, string $Props, int $Size, int $Want, float $Deadline, bool $Two): string
    {
        if ($Props === '' || ($Two ? \strlen($Props) < 1 : \strlen($Props) < 5)) {
            throw new \RuntimeException('Bad properties.');
        }
        $Decoder = new LzmaDecoder($Want, $Deadline);
        $Out = $Two ? $Decoder->decodeLzma2($In) : $Decoder->decodeLzma($In, \ord($Props[0]), $Size);
        if ($Decoder->Truncated && (\strlen($Out) < $Want || $Want < $Size)) {
            $this->Truncated = true;
        }
        return $Out;
    }

    /**
     * Decodes BZip2 data.
     *
     * @param string $In The compressed data.
     * @param int $Want The most that should be decoded.
     * @param float $Deadline When to stop decoding.
     * @return string
     */
    private function bzip2(string $In, int $Want, float $Deadline): string
    {
        $Decoder = new Bzip2Decoder(\max(1, $Want), $Deadline);
        $Out = $Decoder->decode($In);
        if ($Decoder->Truncated) {
            $this->Truncated = true;
        }
        return $Out;
    }

    /**
     * Inflates raw deflated data.
     *
     * @param string $In The compressed data.
     * @param int $Max The most that should be inflated.
     * @return string
     */
    private static function inflate(string $In, int $Max): string
    {
        if (!\function_exists('inflate_init')) {
            throw new \RuntimeException('Not available.');
        }
        \set_error_handler(function (): bool {
            return true;
        });
        $Out = '';
        $Context = \inflate_init(\ZLIB_ENCODING_RAW);
        if ($Context !== false) {
            for ($Offset = 0, $Len = \strlen($In); $Offset < $Len; $Offset += 8192) {
                $Piece = \inflate_add($Context, \substr($In, $Offset, 8192));
                if ($Piece === false) {
                    break;
                }
                $Out .= $Piece;
                if (\strlen($Out) >= $Max || \inflate_get_status($Context) === \ZLIB_STREAM_END) {
                    break;
                }
            }
        }
        \restore_error_handler();
        return \substr($Out, 0, $Max);
    }
}
