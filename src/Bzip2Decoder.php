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
 * This file: BZip2 decoder (last modified: 2026.11.30).
 */

namespace phpMussel\Core;

/**
 * A decoder for BZip2 compressed data, written in plain PHP (so it doesn't
 * depend on the bz2 extension or on temporary files), and written to be safe
 * to use on hostile input:
 *
 * - The size of the output is always limited (including within a block, where
 *   the format allows a single block to expand to dozens of megabytes).
 * - Decoding can be given a deadline.
 * - Corrupt data stops the decoding (returning whatever had been decoded up
 *   to then) and never throws.
 *
 * Checksums aren't verified (scanning doesn't need them). The obsolete
 * "randomised" blocks (which no current encoder produces) aren't supported.
 *
 * When the limits stop decoding early (or when something couldn't be decoded
 * because it isn't supported), the "Truncated" property is set to true. When
 * the data is corrupt, the "Corrupt" property is set to true.
 *
 * @link https://en.wikipedia.org/wiki/Bzip2#File_format
 */
class Bzip2Decoder
{
    /** @var bool True when decoding stopped early because of a limit (or because something wasn't supported). */
    public $Truncated = false;

    /** @var bool True when the data turned out to be corrupt. */
    public $Corrupt = false;

    /** @var string The output. */
    private $Out = '';

    /** @var int The most the output may reach. */
    private $MaxOut;

    /** @var float The time (as returned by microtime) by which decoding should stop (zero for no deadline). */
    private $Deadline;

    /** @var bool Set when decoding mustn't continue. */
    private $Stop = false;

    /** Bit reader state (reading forwards, most significant bit first). */
    private $S = '';
    private $P = 0;
    private $Len = 0;
    private $Acc = 0;
    private $K = 0;
    private $Over = false;

    /**
     * Construct the decoder.
     *
     * @param int $MaxOut The most that the output may reach (in bytes).
     * @param float $Deadline The time (as returned by microtime) by which decoding should stop (zero or less for no deadline).
     */
    public function __construct(int $MaxOut, float $Deadline = 0.0)
    {
        $this->MaxOut = \max(1, $MaxOut);
        $this->Deadline = $Deadline;
    }

    /**
     * Checks whether data begins like BZip2 data would (the header, and then
     * either the magic number of a block or the one for the end of the stream).
     *
     * @param string $Data The data to check.
     * @return bool
     */
    public static function looksLikeBzip2(string $Data): bool
    {
        if (\strlen($Data) < 10 || \substr($Data, 0, 3) !== 'BZh' || $Data[3] < '1' || $Data[3] > '9') {
            return false;
        }
        $Magic = \substr($Data, 4, 6);
        return $Magic === "\x31\x41\x59\x26\x53\x59" || $Magic === "\x17\x72\x45\x38\x50\x90";
    }

    /**
     * Decode data (every stream in it).
     *
     * @param string $In The compressed data.
     * @return string What was decoded.
     */
    public function decode(string $In): string
    {
        $this->Out = '';
        $this->S = $In;
        $this->Len = \strlen($In);
        $Start = 0;
        $Streams = 0;
        while (!$this->Stop && $Start + 10 <= $this->Len) {
            if (\substr($In, $Start, 3) !== 'BZh' || $In[$Start + 3] < '1' || $In[$Start + 3] > '9') {
                if ($Streams === 0) {
                    $this->Corrupt = true;
                }
                break;
            }
            $Streams++;
            $BlockMax = (int)$In[$Start + 3] * 100000;
            $this->P = $Start + 4;
            $this->Acc = 0;
            $this->K = 0;
            $this->Over = false;
            while (!$this->Stop) {
                $Magic = ($this->bits(24) << 24) | $this->bits(24);
                if ($this->Over) {
                    $this->Corrupt = true;
                    break 2;
                }
                if ($Magic === 0x177245385090) {
                    /** End of the stream (and a checksum), after which the next stream (if any) begins on a byte boundary. */
                    $this->bits(32);
                    $Start = $this->P - \intdiv($this->K, 8);
                    break;
                }
                if ($Magic !== 0x314159265359) {
                    $this->Corrupt = true;
                    break 2;
                }
                if (!$this->block($BlockMax)) {
                    break 2;
                }
                if ($this->timeUp()) {
                    break 2;
                }
            }
        }
        $this->S = '';
        return $this->Out;
    }

    /**
     * Checks the deadline.
     *
     * @return bool True when time has run out (and decoding should stop).
     */
    private function timeUp(): bool
    {
        if ($this->Deadline > 0.0 && \microtime(true) > $this->Deadline) {
            $this->Truncated = true;
            $this->Stop = true;
            return true;
        }
        return false;
    }

    /**
     * Reads bits.
     *
     * @param int $N How many bits (up to 32).
     * @return int
     */
    private function bits(int $N): int
    {
        while ($this->K <= 48 && $this->P < $this->Len) {
            $this->Acc = (($this->Acc << 8) | \ord($this->S[$this->P++])) & 0xFFFFFFFFFFFFFF;
            $this->K += 8;
        }
        $Mask = (1 << $N) - 1;
        if ($this->K >= $N) {
            $this->K -= $N;
            return ($this->Acc >> $this->K) & $Mask;
        }
        /** Asked for more than there is (the missing bits are zeros). */
        $this->Over = true;
        $Value = ($this->Acc << ($N - $this->K)) & $Mask;
        $this->K = 0;
        return $Value;
    }

    /**
     * Decodes one block (after its magic number).
     *
     * @param int $BlockMax The largest number of bytes that the block may contain.
     * @return bool False when decoding mustn't continue.
     */
    private function block(int $BlockMax): bool
    {
        /** Don't let a block exhaust PHP's memory (the arrays involved take around 40 bytes for every byte in the block). */
        if (ArchiveHandler::memoryHeadroom(\PHP_INT_MAX) < $BlockMax * 40) {
            $this->Truncated = true;
            $this->Stop = true;
            return false;
        }

        /** Checksum, the (obsolete) randomised flag, and where the original data starts in the sorted block. */
        $this->bits(32);
        $Random = $this->bits(1);
        $OrigPtr = $this->bits(24);
        if ($Random) {
            $this->Truncated = true;
            $this->Stop = true;
            return false;
        }

        /** Which byte values are used. */
        $Used = $this->bits(16);
        $Unseq = [];
        for ($I = 0; $I < 16; $I++) {
            if (($Used & (0x8000 >> $I)) !== 0) {
                $Map = $this->bits(16);
                for ($J = 0; $J < 16; $J++) {
                    if (($Map & (0x8000 >> $J)) !== 0) {
                        $Unseq[] = $I * 16 + $J;
                    }
                }
            }
        }
        $InUse = \count($Unseq);
        if ($InUse === 0 || $this->Over) {
            $this->Corrupt = true;
            return false;
        }
        $AlphaSize = $InUse + 2;
        $Eob = $InUse + 1;

        /** The Huffman tables, and which one applies to which group of fifty symbols. */
        $Groups = $this->bits(3);
        $SelectorCount = $this->bits(15);
        if ($Groups < 2 || $Groups > 6 || $SelectorCount < 1) {
            $this->Corrupt = true;
            return false;
        }
        $Order = \range(0, $Groups - 1);
        $Selectors = [];
        for ($I = 0; $I < $SelectorCount; $I++) {
            $J = 0;
            while ($this->bits(1) === 1) {
                if (++$J >= $Groups || $this->Over) {
                    $this->Corrupt = true;
                    return false;
                }
            }
            $Pick = $Order[$J];
            for (; $J > 0; $J--) {
                $Order[$J] = $Order[$J - 1];
            }
            $Order[0] = $Pick;
            $Selectors[$I] = $Pick;
        }
        $Tables = [];
        for ($T = 0; $T < $Groups; $T++) {
            $Lengths = [];
            $Current = $this->bits(5);
            for ($I = 0; $I < $AlphaSize; $I++) {
                while (true) {
                    if ($Current < 1 || $Current > 20 || $this->Over) {
                        $this->Corrupt = true;
                        return false;
                    }
                    if ($this->bits(1) === 0) {
                        break;
                    }
                    $Current += $this->bits(1) === 0 ? 1 : -1;
                }
                $Lengths[$I] = $Current;
            }
            $Table = self::buildTable($Lengths);
            if ($Table === null) {
                $this->Corrupt = true;
                return false;
            }
            $Tables[$T] = $Table;
        }

        /** The symbols (run lengths, and indexes into a move-to-front list of the bytes). */
        $Yy = \range(0, $InUse - 1);
        $Counts = \array_fill(0, 256, 0);
        $Block = '';
        $NBlock = 0;
        $GroupNo = -1;
        $GroupPos = 0;
        $InRun = false;
        $Es = 0;
        $N = 1;
        $Acc = $this->Acc;
        $K = $this->K;
        $P = $this->P;
        $Len = $this->Len;
        $In = $this->S;
        $Ok = true;
        while (true) {
            if ($GroupPos === 0) {
                if (++$GroupNo >= $SelectorCount) {
                    $Ok = false;
                    break;
                }
                $GroupPos = 50;
                [$Table, $Count, $Base, $Offs, $Perm] = $Tables[$Selectors[$GroupNo]];
            }
            $GroupPos--;
            while ($K <= 48 && $P < $Len) {
                $Acc = (($Acc << 8) | \ord($In[$P++])) & 0xFFFFFFFFFFFFFF;
                $K += 8;
            }
            $Peek = $K >= 10 ? (($Acc >> ($K - 10)) & 1023) : (($Acc << (10 - $K)) & 1023);
            $Entry = $Table[$Peek];
            if ($Entry !== 0) {
                $Bits = $Entry & 31;
                $Symbol = $Entry >> 5;
            } else {
                /** A code longer than ten bits. */
                $Symbol = -1;
                for ($Bits = 11; $Bits <= 20; $Bits++) {
                    $Code = $K >= $Bits ? (($Acc >> ($K - $Bits)) & ((1 << $Bits) - 1)) : (($Acc << ($Bits - $K)) & ((1 << $Bits) - 1));
                    $Rel = $Code - $Base[$Bits];
                    if ($Rel >= 0 && $Rel < $Count[$Bits]) {
                        $Symbol = $Perm[$Offs[$Bits] + $Rel];
                        break;
                    }
                }
                if ($Symbol < 0) {
                    $Ok = false;
                    break;
                }
            }
            if ($Bits > $K) {
                $Ok = false;
                break;
            }
            $K -= $Bits;
            if ($Symbol <= 1) {
                /** Part of the length of a run of the byte at the front of the list (in bijective base two). */
                if (!$InRun) {
                    $InRun = true;
                    $Es = 0;
                    $N = 1;
                }
                $Es += ($Symbol + 1) * $N;
                $N <<= 1;
                if ($N > 4194304) {
                    $Ok = false;
                    break;
                }
                continue;
            }
            if ($InRun) {
                if ($NBlock + $Es > $BlockMax) {
                    $Ok = false;
                    break;
                }
                $Byte = $Unseq[$Yy[0]];
                $Counts[$Byte] += $Es;
                $Block .= \str_repeat(\chr($Byte), $Es);
                $NBlock += $Es;
                $InRun = false;
            }
            if ($Symbol === $Eob) {
                break;
            }
            if ($NBlock >= $BlockMax) {
                $Ok = false;
                break;
            }
            $Index = $Symbol - 1;
            $Value = $Yy[$Index];
            for ($J = $Index; $J > 0; $J--) {
                $Yy[$J] = $Yy[$J - 1];
            }
            $Yy[0] = $Value;
            $Byte = $Unseq[$Value];
            $Counts[$Byte]++;
            $Block .= \chr($Byte);
            $NBlock++;
        }
        $this->Acc = $Acc;
        $this->K = $K;
        $this->P = $P;
        if (!$Ok || $NBlock === 0 || $OrigPtr >= $NBlock) {
            $this->Corrupt = true;
            return false;
        }
        unset($Yy, $Tables);

        /** Undo the Burrows-Wheeler transform, and the run length encoding which was applied to the data before it. */
        $Next = [];
        foreach (\str_split($Block, 65536) as $Piece) {
            foreach (\unpack('C*', $Piece) as $Byte) {
                $Next[] = $Byte;
            }
        }
        unset($Block, $Piece);
        $Cumulative = [];
        $Sum = 0;
        for ($I = 0; $I < 256; $I++) {
            $Cumulative[$I] = $Sum;
            $Sum += $Counts[$I];
        }
        for ($I = 0; $I < $NBlock; $I++) {
            $Next[$Cumulative[$Next[$I] & 255]++] |= $I << 8;
        }
        $Room = $this->MaxOut - \strlen($this->Out);
        $Chunk = '';
        $Run = 0;
        $Previous = -1;
        $Pos = $Next[$OrigPtr] >> 8;
        for ($I = 0; $I < $NBlock; $I++) {
            $Pos = $Next[$Pos];
            $Byte = $Pos & 255;
            $Pos >>= 8;
            if ($Run === 4) {
                if ($Byte > 0) {
                    $Chunk .= \str_repeat(\chr($Previous), $Byte);
                    if (\strlen($Chunk) > $Room) {
                        break;
                    }
                }
                $Run = 0;
                $Previous = -1;
                continue;
            }
            if ($Byte === $Previous) {
                $Run++;
            } else {
                $Run = 1;
                $Previous = $Byte;
            }
            $Chunk .= \chr($Byte);
        }
        if (\strlen($Chunk) > $Room) {
            $this->Out .= \substr($Chunk, 0, $Room);
            $this->Truncated = true;
            $this->Stop = true;
            return false;
        }
        $this->Out .= $Chunk;
        return true;
    }

    /**
     * Builds a table for decoding Huffman codes.
     *
     * @param int[] $Lengths The length of the code for each symbol.
     * @return array|null A lookup table for codes of up to ten bits, and for longer ones: how many codes there are of each length, the first code of each length, where each length begins in the list of symbols, and that list (or null when the lengths aren't valid).
     */
    private static function buildTable(array $Lengths): ?array
    {
        $ByLength = [];
        foreach ($Lengths as $Symbol => $Length) {
            $ByLength[$Length][] = $Symbol;
        }
        $Table = \array_fill(0, 1024, 0);
        $Count = \array_fill(0, 21, 0);
        $Base = \array_fill(0, 21, 0);
        $Offs = \array_fill(0, 21, 0);
        $Perm = [];
        $Code = 0;
        for ($Length = 1; $Length <= 20; $Length++) {
            $Base[$Length] = $Code;
            $Offs[$Length] = \count($Perm);
            foreach ($ByLength[$Length] ?? [] as $Symbol) {
                $Perm[] = $Symbol;
                $Count[$Length]++;
                if ($Length <= 10) {
                    $From = $Code << (10 - $Length);
                    $To = $From + (1 << (10 - $Length));
                    if ($To > 1024) {
                        return null;
                    }
                    $Entry = ($Symbol << 5) | $Length;
                    for ($I = $From; $I < $To; $I++) {
                        $Table[$I] = $Entry;
                    }
                }
                $Code++;
            }
            if ($Code > (1 << $Length)) {
                return null;
            }
            $Code <<= 1;
        }
        return [$Table, $Count, $Base, $Offs, $Perm];
    }
}
