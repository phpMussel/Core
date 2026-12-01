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
 * This file: LHA decoder, for the "lh4", "lh5", "lh6" and "lh7" methods (last modified: 2026.12.01).
 */

namespace phpMussel\Core;

/**
 * A decoder for the compression methods which LHA (LZH) archives use most
 * ("-lh4-" to "-lh7-": LZSS with static Huffman coding, differing in how far back
 * a match can reach), written in plain PHP.
 *
 * Written to be safe to use on hostile input: the size of the output is always
 * limited, decoding can be given a deadline, nothing declared by the data is used
 * to allocate anything, and corrupt data stops the decoding (returning whatever
 * had been decoded up to then) and never throws.
 *
 * When a limit stops decoding early, the "Truncated" property is set to true.
 * When the data is corrupt (or ends too soon), the "Corrupt" property is set to true.
 *
 * @link https://en.wikipedia.org/wiki/LHA_(file_format)
 */
class LhDecoder
{
    /** How many symbols the tree for literals and match lengths has. */
    private const NC = 510;

    /** How many symbols the tree which describes the lengths of the other trees' codes has. */
    private const NT = 19;

    /** How many bits are looked up at once when decoding a Huffman code. */
    private const FAST_BITS = 10;

    /** @var bool True when decoding stopped early because of a limit. */
    public $Truncated = false;

    /** @var bool True when the data turned out to be corrupt. */
    public $Corrupt = false;

    /** @var int The most the output may reach. */
    private $MaxOut;

    /** @var float The time (as returned by microtime) by which decoding should stop (zero for no deadline). */
    private $Deadline;

    /** Bit reader state (reading forwards, most significant bit first). */
    private $S = '';
    private $P = 0;
    private $Len = 0;
    private $Buf = 0;
    private $Cnt = 0;

    /**
     * Construct the object.
     *
     * @param int $MaxOut The most that the output may reach (in bytes).
     * @param float $Deadline The time (as returned by microtime) by which decoding should stop (zero for no deadline).
     */
    public function __construct(int $MaxOut, float $Deadline = 0.0)
    {
        $this->MaxOut = \max(1, $MaxOut);
        $this->Deadline = $Deadline;
    }

    /**
     * Works out how many bits a method's window has.
     *
     * @param string $Method The method (such as "lh5").
     * @return int The number of bits (zero if the method isn't one of those which this decodes).
     */
    public static function windowBits(string $Method): int
    {
        return ['lh4' => 12, 'lh5' => 13, 'lh6' => 15, 'lh7' => 16][$Method] ?? 0;
    }

    /**
     * Decodes data.
     *
     * @param string $In The compressed data.
     * @param int $Size How large the data says it will be when decoded.
     * @param int $WindowBits How many bits the window has (12 to 16).
     * @return string The decoded data.
     */
    public function decode(string $In, int $Size, int $WindowBits): string
    {
        if ($WindowBits < 12 || $WindowBits > 16) {
            $this->Corrupt = true;
            return '';
        }
        $Target = \min($Size, $this->MaxOut);
        if ($Target < $Size) {
            $this->Truncated = true;
        }
        $this->S = $In;
        $this->P = 0;
        $this->Len = \strlen($In);
        $this->Buf = 0;
        $this->Cnt = 0;
        $Window = 1 << $WindowBits;
        $PositionSymbols = $WindowBits + 1;
        $PositionBits = $WindowBits <= 13 ? 4 : 5;

        /** The window starts out full of spaces (so that is what a match which reaches back too far finds). */
        $W = \str_repeat(' ', $Window);
        $Len = $Window;
        $End = $Window + $Target;
        $Block = 0;
        $CTree = $PTree = null;
        $Count = 0;

        while ($Len < $End) {
            if ($Block === 0) {
                if ($this->overrun()) {
                    $this->Corrupt = true;
                    break;
                }
                if ($this->Deadline > 0.0 && \microtime(true) > $this->Deadline) {
                    $this->Truncated = true;
                    break;
                }
                $Block = $this->bits(16);
                $Pre = $this->lengths(self::NT, 5, 3);
                $CTree = $Pre === null ? null : $this->characterTree($Pre);
                $PTree = $CTree === null ? null : $this->lengths($PositionSymbols, $PositionBits, -1);
                if ($PTree !== null && !isset($PTree['Const'])) {
                    $PTree = $this->tree($PTree['Lens'], $PositionSymbols);
                }
                if ($Block === 0 || $CTree === null || $PTree === null) {
                    $this->Corrupt = true;
                    break;
                }
            }
            $Block--;
            if (($Count++ & 4095) === 0 && $this->Deadline > 0.0 && \microtime(true) > $this->Deadline) {
                $this->Truncated = true;
                break;
            }
            $Sym = $this->sym($CTree);
            if ($Sym < 0) {
                $this->Corrupt = true;
                break;
            }
            if ($Sym < 256) {
                $W .= \chr($Sym);
                $Len++;
                continue;
            }
            $Match = $Sym - 253;
            $Pos = $this->sym($PTree);
            if ($Pos < 0) {
                $this->Corrupt = true;
                break;
            }
            if ($Pos > 1) {
                $Pos = (1 << ($Pos - 1)) + $this->bits($Pos - 1);
            }
            $Dist = $Pos + 1;
            if ($Dist > $Window || $Dist > $Len) {
                $this->Corrupt = true;
                break;
            }
            $Match = \min($Match, $End - $Len);
            if ($Dist >= $Match) {
                $W .= \substr($W, $Len - $Dist, $Match);
            } else {
                $W .= \substr(\str_repeat(\substr($W, $Len - $Dist, $Dist), \intdiv($Match, $Dist) + 1), 0, $Match);
            }
            $Len += $Match;
        }
        if ($Len < $End && !$this->Truncated) {
            /** Ended too soon. */
            $this->Corrupt = true;
        }
        return \substr($W, $Window, $Len - $Window);
    }

    /**
     * Reads the tree of the literals and match lengths (its code lengths are described by codes of the tree before it).
     *
     * @param array|null $Pre The tree which describes code lengths (or a constant).
     * @return array|null The tree (or a constant), or null if it doesn't make sense.
     */
    private function characterTree(?array $Pre): ?array
    {
        $Pre = isset($Pre['Const']) ? $Pre : $this->tree($Pre['Lens'], self::NT);
        if ($Pre === null) {
            return null;
        }
        $N = $this->bits(9);
        if ($N === 0) {
            return ['Const' => $this->bits(9)];
        }
        if ($N > self::NC) {
            return null;
        }
        $Lens = \array_fill(0, self::NC, 0);
        for ($I = 0; $I < $N;) {
            $C = $this->sym($Pre);
            if ($C < 0) {
                return null;
            }
            if ($C > 2) {
                $Lens[$I++] = $C - 2;
                continue;
            }
            $Run = $C === 0 ? 1 : ($C === 1 ? $this->bits(4) + 3 : $this->bits(9) + 20);
            if ($I + $Run > $N) {
                return null;
            }
            $I += $Run;
        }
        if ($this->overrun()) {
            return null;
        }
        return $this->tree($Lens, self::NC);
    }

    /**
     * Reads the code lengths of a (small) tree.
     *
     * @param int $Symbols How many symbols the tree can have.
     * @param int $CountBits How many bits the count of lengths takes.
     * @param int $Special After which symbol a count of zero lengths which follow it is given (or -1 for none).
     * @return array|null The lengths (as "Lens"), or a constant (as "Const"), or null if it doesn't make sense.
     */
    private function lengths(int $Symbols, int $CountBits, int $Special): ?array
    {
        $N = $this->bits($CountBits);
        if ($N === 0) {
            return ['Const' => $this->bits($CountBits)];
        }
        if ($N > $Symbols) {
            return null;
        }
        $Lens = \array_fill(0, $Symbols, 0);
        for ($I = 0; $I < $N;) {
            $C = $this->bits(3);
            if ($C === 7) {
                while ($this->bits(1) === 1) {
                    if (++$C > 16) {
                        return null;
                    }
                }
            }
            $Lens[$I++] = $C;
            if ($I === $Special) {
                $I = \min($Symbols, $I + $this->bits(2));
            }
        }
        return $this->overrun() ? null : ['Lens' => $Lens];
    }

    /**
     * Builds a decoding table from code lengths.
     *
     * @param array $Lens The code lengths.
     * @param int $Count How many symbols there are.
     * @return array|null The table, or null if the lengths can't be a code.
     */
    private function tree(array $Lens, int $Count): ?array
    {
        $Counts = \array_fill(0, 17, 0);
        for ($I = 0; $I < $Count; $I++) {
            $Counts[$Lens[$I]]++;
        }
        if ($Counts[0] === $Count) {
            return null;
        }
        $Counts[0] = 0;

        /** Must be a complete code. */
        $Left = 1;
        for ($L = 1; $L <= 16; $L++) {
            $Left = ($Left << 1) - $Counts[$L];
            if ($Left < 0) {
                return null;
            }
        }
        if ($Left !== 0) {
            return null;
        }
        $First = [];
        $Offset = [];
        $Code = 0;
        $Index = 0;
        for ($L = 1; $L <= 16; $L++) {
            $First[$L] = $Code;
            $Offset[$L] = $Index;
            $Code = ($Code + $Counts[$L]) << 1;
            $Index += $Counts[$L];
        }
        $Sorted = [];
        $Next = $First;
        $Fast = \array_fill(0, 1 << self::FAST_BITS, -1);
        for ($Sym = 0; $Sym < $Count; $Sym++) {
            $L = $Lens[$Sym];
            if ($L === 0) {
                continue;
            }
            $Assigned = $Next[$L]++;
            $Sorted[$Offset[$L] + $Assigned - $First[$L]] = $Sym;
            if ($L <= self::FAST_BITS) {
                $Shift = self::FAST_BITS - $L;
                $Entry = ($Sym << 5) | $L;
                for ($J = $Assigned << $Shift, $End = ($Assigned + 1) << $Shift; $J < $End; $J++) {
                    $Fast[$J] = $Entry;
                }
            }
        }
        return ['Fast' => $Fast, 'First' => $First, 'Counts' => $Counts, 'Offset' => $Offset, 'Sorted' => $Sorted];
    }

    /**
     * Decodes one symbol.
     *
     * @param array $Tree The tree (or constant).
     * @return int The symbol, or -1 when there isn't a valid one.
     */
    private function sym(array $Tree): int
    {
        if (isset($Tree['Const'])) {
            return $Tree['Const'];
        }
        while ($this->Cnt < 16) {
            $this->Buf = (($this->Buf << 8) | ($this->P < $this->Len ? \ord($this->S[$this->P]) : 0)) & 0xFFFFFFFFFF;
            $this->P++;
            $this->Cnt += 8;
        }
        $Peek = ($this->Buf >> ($this->Cnt - 16)) & 0xFFFF;
        $Entry = $Tree['Fast'][$Peek >> (16 - self::FAST_BITS)];
        if ($Entry >= 0) {
            $this->Cnt -= $Entry & 31;
            return $Entry >> 5;
        }
        for ($L = self::FAST_BITS + 1; $L <= 16; $L++) {
            $Code = $Peek >> (16 - $L);
            if ($Code < $Tree['First'][$L] + $Tree['Counts'][$L]) {
                $this->Cnt -= $L;
                return $Tree['Sorted'][$Tree['Offset'][$L] + $Code - $Tree['First'][$L]] ?? -1;
            }
        }
        return -1;
    }

    /**
     * Reads bits (most significant first).
     *
     * @param int $N How many (up to 16).
     * @return int
     */
    private function bits(int $N): int
    {
        while ($this->Cnt < $N) {
            $this->Buf = (($this->Buf << 8) | ($this->P < $this->Len ? \ord($this->S[$this->P]) : 0)) & 0xFFFFFFFFFF;
            $this->P++;
            $this->Cnt += 8;
        }
        $this->Cnt -= $N;
        return ($this->Buf >> $this->Cnt) & ((1 << $N) - 1);
    }

    /**
     * Works out whether more has been read than there is.
     *
     * @return bool
     */
    private function overrun(): bool
    {
        return $this->P * 8 - $this->Cnt > $this->Len * 8;
    }
}
