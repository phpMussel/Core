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
 * This file: LZMA and LZMA2 decoder (last modified: 2026.11.29).
 */

namespace phpMussel\Core;

/**
 * A decoder for LZMA and LZMA2 compressed data, written in plain PHP (so it
 * doesn't depend on any extension or external program), and written to be
 * safe to use on hostile input:
 *
 * - The size of the output is always limited. Nothing is ever allocated based
 *   on a size which the data itself declares (the output is its own
 *   dictionary, so dictionary sizes declared by the data are irrelevant).
 * - Decoding can be given a deadline, because worst case decoding speed is
 *   slow enough in PHP (about 1 MB/s for incompressible data) that limiting
 *   only the size of the output wouldn't limit the time spent.
 * - Corrupt data stops the decoding (returning whatever had been decoded up
 *   to then) and never throws.
 *
 * When the limits stop decoding early, the "Truncated" property is set to
 * true. When the data is corrupt, the "Corrupt" property is set to true.
 *
 * @link https://github.com/jljusten/LZMA-SDK/blob/master/DOC/lzma-specification.txt
 * @link https://tukaani.org/xz/xz-file-format.txt
 */
class LzmaDecoder
{
    /** Offsets into the probability array. */
    private const IS_MATCH = 0;
    private const IS_REP = 192;
    private const IS_REP_G0 = 204;
    private const IS_REP_G1 = 216;
    private const IS_REP_G2 = 228;
    private const IS_REP0_LONG = 240;
    private const POS_SLOT = 432;
    private const SPEC_POS = 688;
    private const ALIGN = 803;
    private const LEN = 819;
    private const REP_LEN = 1333;
    private const LITERAL = 1847;

    /** @var bool True when decoding stopped early because of a limit. */
    public $Truncated = false;

    /** @var bool True when the data turned out to be corrupt. */
    public $Corrupt = false;

    /** @var int How many bytes of input decodeLzma2 used (when it got as far as the end of the LZMA2 data). */
    public $Consumed = 0;

    /** @var string The output (which is also the dictionary). */
    private $Out = '';

    /** @var int The most the output may reach. */
    private $MaxOut;

    /** @var float The time (as returned by microtime) by which decoding should stop (zero for no deadline). */
    private $Deadline;

    /** @var int The position in the output where the current dictionary begins. */
    private $DictStart = 0;

    /** @var int[] The probabilities. */
    private $Probs = [];

    /** @var int Properties. */
    private $Lc = 0;
    private $Lp = 0;
    private $Pb = 0;

    /** @var int The LZMA state, and the four most recent distances. */
    private $State = 0;
    private $R0 = 0;
    private $R1 = 0;
    private $R2 = 0;
    private $R3 = 0;

    /** @var int The range decoder's state. */
    private $Range = 0;
    private $Code = 0;

    /** @var string The input currently being decoded, its read position, and where it ends. */
    private $In = '';
    private $P = 0;
    private $End = 0;

    /**
     * Construct the object.
     *
     * @param int $MaxOut The most that will be returned.
     * @param float $Deadline When to give up (zero for never).
     */
    public function __construct(int $MaxOut, float $Deadline = 0.0)
    {
        $this->MaxOut = \max(0, $MaxOut);
        $this->Deadline = $Deadline;
    }

    /**
     * Decodes a raw LZMA stream.
     *
     * @param string $In The compressed data.
     * @param int $Props The properties byte (as in the first byte of an LZMA header).
     * @param int $Size The size the output should have (negative if unknown, in which case an end marker is needed).
     * @return string The decoded data.
     */
    public function decodeLzma(string $In, int $Props, int $Size = -1): string
    {
        if (!$this->setProps($Props) || \strlen($In) < 5) {
            $this->Corrupt = true;
            return '';
        }
        $this->resetState();
        $Target = $Size < 0 ? $this->MaxOut : \min($Size, $this->MaxOut);
        if ($Size >= 0 && $Size > $this->MaxOut) {
            $this->Truncated = true;
        }
        $this->In = $In;
        $this->chunk(0, \strlen($In), $Target, $Size < 0);
        $this->In = '';
        return $this->takeOutput();
    }

    /**
     * Decodes a raw LZMA2 stream.
     *
     * @param string $In The compressed data.
     * @param int $Offset Where the LZMA2 data begins in the input.
     * @param int $Length The length of the input to consider from there (negative for all that remains).
     * @return string The decoded data.
     */
    public function decodeLzma2(string $In, int $Offset = 0, int $Length = -1): string
    {
        $this->In = $In;
        $Len = $Length < 0 ? \strlen($In) : \min(\strlen($In), $Offset + $Length);
        $P = $Offset;
        $NeedDict = true;
        $NeedProps = true;
        $Prev = 0;
        while ($P < $Len) {
            $Control = \ord($In[$P++]);
            if ($Control === 0) {
                $this->Consumed = $P - $Offset;
                break;
            }
            if ($Control < 0x80) {
                if ($Control > 2 || $P + 2 > $Len) {
                    $this->Corrupt = true;
                    break;
                }
                $Size = ((\ord($In[$P]) << 8) | \ord($In[$P + 1])) + 1;
                $P += 2;
                if ($Control === 1) {
                    $this->DictStart = \strlen($this->Out);
                    $NeedDict = false;
                } elseif ($NeedDict) {
                    $this->Corrupt = true;
                    break;
                }
                if ($P + $Size > $Len) {
                    $this->Corrupt = true;
                    break;
                }
                $Room = $this->MaxOut - \strlen($this->Out);
                if ($Size > $Room) {
                    $this->Out .= \substr($In, $P, \max(0, $Room));
                    $this->Truncated = true;
                    break;
                }
                $this->Out .= \substr($In, $P, $Size);
                $P += $Size;
                continue;
            }
            if ($P + 4 > $Len) {
                $this->Corrupt = true;
                break;
            }
            $Unpacked = ((($Control & 0x1F) << 16) | (\ord($In[$P]) << 8) | \ord($In[$P + 1])) + 1;
            $Packed = ((\ord($In[$P + 2]) << 8) | \ord($In[$P + 3])) + 1;
            $P += 4;
            $Mode = ($Control >> 5) & 3;
            if ($Mode === 3) {
                $this->DictStart = \strlen($this->Out);
                $NeedDict = false;
            }
            if ($NeedDict) {
                $this->Corrupt = true;
                break;
            }
            if ($Mode >= 2) {
                if ($P >= $Len || !$this->setProps(\ord($In[$P++])) || $this->Lc + $this->Lp > 4) {
                    $this->Corrupt = true;
                    break;
                }
                $NeedProps = false;
            } elseif ($NeedProps) {
                $this->Corrupt = true;
                break;
            }
            if ($Mode >= 1) {
                $this->resetState();
            }
            if ($P + $Packed > $Len || $Packed < 5) {
                $this->Corrupt = true;
                break;
            }
            $Target = \min(\strlen($this->Out) + $Unpacked, $this->MaxOut);
            $Prev = \strlen($this->Out);
            $this->chunk($P, $P + $Packed, $Target, false);
            if ($this->Corrupt || $this->Truncated) {
                break;
            }
            if (\strlen($this->Out) < $Prev + $Unpacked) {
                if (\strlen($this->Out) >= $this->MaxOut) {
                    $this->Truncated = true;
                } else {
                    $this->Corrupt = true;
                }
                break;
            }
            $P += $Packed;
        }
        $this->In = '';
        return $this->takeOutput();
    }

    /**
     * Hands over the output.
     *
     * @return string
     */
    private function takeOutput(): string
    {
        $Out = $this->Out;
        $this->Out = '';
        return $Out;
    }

    /**
     * Sets lc, lp and pb from the properties byte.
     *
     * @param int $Props The byte.
     * @return bool False if it isn't valid.
     */
    private function setProps(int $Props): bool
    {
        if ($Props >= 225) {
            return false;
        }
        $this->Lc = $Props % 9;
        $Props = \intdiv($Props, 9);
        $this->Lp = $Props % 5;
        $this->Pb = \intdiv($Props, 5);

        /** The literal probabilities take 0x300 << (lc + lp) entries, so don't allow absurd values (nothing sensible uses them). */
        return $this->Lc + $this->Lp <= 8;
    }

    /**
     * Resets the probabilities, the state, and the distances.
     *
     * @return void
     */
    private function resetState(): void
    {
        $this->Probs = \array_fill(0, self::LITERAL + (0x300 << ($this->Lc + $this->Lp)), 1024);
        $this->State = $this->R0 = $this->R1 = $this->R2 = $this->R3 = 0;
    }

    /**
     * Decodes a single bit.
     *
     * @param int $I The probability to use.
     * @return int The bit.
     */
    private function bit(int $I): int
    {
        $P = $this->Probs[$I];
        $Bound = ($this->Range >> 11) * $P;
        if ($this->Code < $Bound) {
            $this->Range = $Bound;
            $this->Probs[$I] = $P + ((2048 - $P) >> 5);
            $B = 0;
        } else {
            $this->Range -= $Bound;
            $this->Code -= $Bound;
            $this->Probs[$I] = $P - ($P >> 5);
            $B = 1;
        }
        if ($this->Range < 16777216) {
            $this->Range = ($this->Range << 8) & 0xFFFFFFFF;
            $this->Code = (($this->Code << 8) | ($this->P < $this->End ? \ord($this->In[$this->P]) : 0)) & 0xFFFFFFFF;
            $this->P++;
        }
        return $B;
    }

    /**
     * Decodes bits with fixed probability.
     *
     * @param int $N How many.
     * @return int
     */
    private function direct(int $N): int
    {
        $R = 0;
        while ($N-- > 0) {
            $this->Range >>= 1;
            $this->Code -= $this->Range;
            $T = 0 - (($this->Code >> 31) & 1);
            $this->Code = ($this->Code + ($this->Range & $T)) & 0xFFFFFFFF;
            if ($this->Range < 16777216) {
                $this->Range = ($this->Range << 8) & 0xFFFFFFFF;
                $this->Code = (($this->Code << 8) | ($this->P < $this->End ? \ord($this->In[$this->P]) : 0)) & 0xFFFFFFFF;
                $this->P++;
            }
            $R = ($R << 1) + ($T + 1);
        }
        return $R;
    }

    /**
     * Decodes a bit tree.
     *
     * @param int $Base Where the tree's probabilities begin.
     * @param int $Bits How many bits.
     * @return int
     */
    private function tree(int $Base, int $Bits): int
    {
        $M = 1;
        for ($I = 0; $I < $Bits; $I++) {
            $M = ($M << 1) + $this->bit($Base + $M);
        }
        return $M - (1 << $Bits);
    }

    /**
     * Decodes a reverse bit tree.
     *
     * @param int $Base Where the tree's probabilities begin.
     * @param int $Bits How many bits.
     * @return int
     */
    private function reverseTree(int $Base, int $Bits): int
    {
        $M = 1;
        $S = 0;
        for ($I = 0; $I < $Bits; $I++) {
            $B = $this->bit($Base + $M);
            $M = ($M << 1) + $B;
            $S |= $B << $I;
        }
        return $S;
    }

    /**
     * Decodes a match length (less the minimum of two).
     *
     * @param int $Base Where the length decoder's probabilities begin.
     * @param int $PosState The position state.
     * @return int
     */
    private function length(int $Base, int $PosState): int
    {
        if ($this->bit($Base) === 0) {
            return $this->tree($Base + 2 + ($PosState << 3), 3);
        }
        if ($this->bit($Base + 1) === 0) {
            return 8 + $this->tree($Base + 130 + ($PosState << 3), 3);
        }
        return 16 + $this->tree($Base + 258, 8);
    }

    /**
     * Decodes LZMA data (a range coded chunk) until the output reaches the target.
     *
     * @param int $Start Where the range coded data begins in the input.
     * @param int $End Where it ends.
     * @param int $Target How long the output should become.
     * @param bool $UntilMarker Whether to keep going until an end marker is found (at which point the target doesn't matter).
     * @return void
     */
    private function chunk(int $Start, int $End, int $Target, bool $UntilMarker): void
    {
        if ($End - $Start < 5) {
            $this->Corrupt = true;
            return;
        }
        $In = $this->In;
        $this->P = $Start + 5;
        $this->End = $End;
        $this->Range = 0xFFFFFFFF;
        $this->Code = (\ord($In[$Start + 1]) << 24) | (\ord($In[$Start + 2]) << 16) | (\ord($In[$Start + 3]) << 8) | \ord($In[$Start + 4]);
        $Out = $this->Out;
        $this->Out = '';
        $Pos = \strlen($Out);
        $DictStart = $this->DictStart;
        $State = $this->State;
        $R0 = $this->R0;
        $R1 = $this->R1;
        $R2 = $this->R2;
        $R3 = $this->R3;
        $PbMask = (1 << $this->Pb) - 1;
        $LpMask = (1 << $this->Lp) - 1;
        $Lc = $this->Lc;
        $Ticks = 0;
        $Limit = $UntilMarker ? $this->MaxOut : $Target;
        $Marker = false;
        while ($Pos < $Limit) {
            if ($this->Deadline > 0.0 && (++$Ticks & 0x3FFF) === 0 && \microtime(true) > $this->Deadline) {
                $this->Truncated = true;
                break;
            }

            /** Reading far beyond the end of the input means the input is damaged (some slack is normal). */
            if ($this->P > $End + 16) {
                $this->Corrupt = true;
                break;
            }
            $PosState = $Pos & $PbMask;
            if ($this->bit(self::IS_MATCH + ($State << 4) + $PosState) === 0) {
                $Prev = $Pos > $DictStart ? \ord($Out[$Pos - 1]) : 0;
                $Base = self::LITERAL + 0x300 * ((($Pos & $LpMask) << $Lc) + ($Prev >> (8 - $Lc)));
                $Sym = 1;
                if ($State >= 7) {
                    $From = $Pos - $R0 - 1;
                    if ($From < $DictStart) {
                        $this->Corrupt = true;
                        break;
                    }
                    $Match = \ord($Out[$From]);
                    do {
                        $MatchBit = ($Match >> 7) & 1;
                        $Match <<= 1;
                        $B = $this->bit($Base + ((1 + $MatchBit) << 8) + $Sym);
                        $Sym = ($Sym << 1) | $B;
                        if ($MatchBit !== $B) {
                            break;
                        }
                    } while ($Sym < 0x100);
                }
                while ($Sym < 0x100) {
                    $Sym = ($Sym << 1) | $this->bit($Base + $Sym);
                }
                $Out .= \chr($Sym & 0xFF);
                $Pos++;
                $State = $State < 4 ? 0 : ($State < 10 ? $State - 3 : $State - 6);
                continue;
            }
            if ($this->bit(self::IS_REP + $State) !== 0) {
                if ($Pos <= $DictStart) {
                    $this->Corrupt = true;
                    break;
                }
                if ($this->bit(self::IS_REP_G0 + $State) === 0) {
                    if ($this->bit(self::IS_REP0_LONG + ($State << 4) + $PosState) === 0) {
                        $From = $Pos - $R0 - 1;
                        if ($From < $DictStart) {
                            $this->Corrupt = true;
                            break;
                        }
                        $State = $State < 7 ? 9 : 11;
                        $Out .= $Out[$From];
                        $Pos++;
                        continue;
                    }
                } else {
                    if ($this->bit(self::IS_REP_G1 + $State) === 0) {
                        $Dist = $R1;
                    } else {
                        if ($this->bit(self::IS_REP_G2 + $State) === 0) {
                            $Dist = $R2;
                        } else {
                            $Dist = $R3;
                            $R3 = $R2;
                        }
                        $R2 = $R1;
                    }
                    $R1 = $R0;
                    $R0 = $Dist;
                }
                $Len = $this->length(self::REP_LEN, $PosState);
                $State = $State < 7 ? 8 : 11;
            } else {
                $R3 = $R2;
                $R2 = $R1;
                $R1 = $R0;
                $Len = $this->length(self::LEN, $PosState);
                $State = $State < 7 ? 7 : 10;
                $Slot = $this->tree(self::POS_SLOT + (($Len < 4 ? $Len : 3) << 6), 6);
                if ($Slot < 4) {
                    $R0 = $Slot;
                } else {
                    $Bits = ($Slot >> 1) - 1;
                    $R0 = (2 | ($Slot & 1)) << $Bits;
                    if ($Slot < 14) {
                        $R0 += $this->reverseTree(self::SPEC_POS + $R0 - $Slot, $Bits);
                    } else {
                        $R0 += $this->direct($Bits - 4) << 4;
                        $R0 += $this->reverseTree(self::ALIGN, 4);
                    }
                    if ($R0 === 0xFFFFFFFF) {
                        /** The end marker. */
                        $Marker = true;
                        break;
                    }
                }
            }
            $Len += 2;
            if ($R0 >= $Pos - $DictStart) {
                $this->Corrupt = true;
                break;
            }
            if ($Len > $Limit - $Pos) {
                $Len = $Limit - $Pos;
            }
            $From = $Pos - $R0 - 1;
            if ($R0 + 1 >= $Len) {
                $Out .= \substr($Out, $From, $Len);
            } else {
                for ($I = 0; $I < $Len; $I++) {
                    $Out .= $Out[$From + $I];
                }
            }
            $Pos += $Len;
        }
        $this->State = $State;
        $this->R0 = $R0;
        $this->R1 = $R1;
        $this->R2 = $R2;
        $this->R3 = $R3;
        $this->Out = $Out;
        if ($UntilMarker && !$Marker && !$this->Corrupt && $Pos >= $Limit) {
            $this->Truncated = true;
        }
        $this->In = $In;
    }
}
