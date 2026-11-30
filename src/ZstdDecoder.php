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
 * This file: Zstandard decoder (last modified: 2026.11.30).
 */

namespace phpMussel\Core;

/**
 * A decoder for Zstandard compressed data, written in plain PHP (so it doesn't
 * depend on any extension or external program), and written to be safe to use
 * on hostile input:
 *
 * - The size of the output is always limited. Nothing is ever allocated based
 *   on a size which the data itself declares (the output is its own window,
 *   so window sizes and content sizes declared by the data are irrelevant).
 * - Decoding can be given a deadline.
 * - Corrupt data stops the decoding (returning whatever had been decoded up
 *   to then) and never throws.
 *
 * Frames which need a dictionary can't be decoded (nothing here knows of any
 * dictionaries), and neither can the content checksums be verified (scanning
 * doesn't need them), so they're skipped.
 *
 * When the limits stop decoding early (or when something couldn't be decoded
 * because it needs a dictionary), the "Truncated" property is set to true.
 * When the data is corrupt, the "Corrupt" property is set to true.
 *
 * @link https://datatracker.ietf.org/doc/html/rfc8878
 */
class ZstdDecoder
{
    /** The magic number which begins a frame (as a little-endian integer). */
    public const MAGIC = 0xFD2FB528;

    /** The magic number which begins a frame, as bytes. */
    public const MAGIC_BYTES = "\x28\xB5\x2F\xFD";

    /** @var bool True when decoding stopped early because of a limit (or because a frame needed a dictionary). */
    public $Truncated = false;

    /** @var bool True when the data turned out to be corrupt. */
    public $Corrupt = false;

    /** @var bool True when a frame needed a dictionary. */
    public $Dictionary = false;

    /** @var string The output (which is also the window). */
    private $Out = '';

    /** @var int The most the output may reach. */
    private $MaxOut;

    /** @var float The time (as returned by microtime) by which decoding should stop (zero for no deadline). */
    private $Deadline;

    /** @var bool Set when decoding mustn't continue. */
    private $Stop = false;

    /** @var int Where in the output the current frame begins. */
    private $FrameStart = 0;

    /** @var int[] The three most recent offsets. */
    private $Rep = [1, 4, 8];

    /** @var string[] The Huffman table's symbols (as one-byte strings), indexed by code. */
    private $HufSym = [];

    /** @var int[] The Huffman table's code lengths, indexed by code. */
    private $HufNb = [];

    /** @var int The Huffman table's maximum code length (zero when there isn't a table). */
    private $HufMax = 0;

    /** @var array The FSE tables most recently used (for sequences which repeat them). */
    private $Tables = [null, null, null];

    /** @var array[] Predefined FSE tables, built when first needed. */
    private static $Predefined = [];

    /** Bit reader state (reading backwards from the end of a stream). */
    private $BS = '';
    private $BP = -1;
    private $BLo = 0;
    private $BAcc = 0;
    private $BK = 0;
    private $BOver = false;

    /** The default distributions of the sequence symbols (with an accuracy log for each). */
    private const DEFAULT_LL = [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1];
    private const DEFAULT_ML = [1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1];
    private const DEFAULT_OF = [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];

    /** Literal length codes: baselines and the number of extra bits. */
    private const LL_BASE = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];
    private const LL_BITS = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    /** Match length codes: baselines and the number of extra bits. */
    private const ML_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539];
    private const ML_BITS = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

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
     * Checks whether data begins like Zstandard data would (a frame, or a
     * skippable frame).
     *
     * @param string $Data The data to check.
     * @return bool
     */
    public static function looksLikeZstd(string $Data): bool
    {
        if (\strlen($Data) < 5) {
            return false;
        }
        $Magic = \unpack('V', $Data)[1];
        return $Magic === self::MAGIC || ($Magic & 0xFFFFFFF0) === 0x184D2A50;
    }

    /**
     * Decode data (every frame in it).
     *
     * @param string $In The compressed data.
     * @return string What was decoded.
     */
    public function decode(string $In): string
    {
        $this->Out = '';
        $Len = \strlen($In);
        $P = 0;
        $Frames = 0;
        while ($P + 4 <= $Len && !$this->Stop) {
            $Magic = \unpack('V', $In, $P)[1];
            if (($Magic & 0xFFFFFFF0) === 0x184D2A50) {
                /** Skippable frame. */
                if ($P + 8 > $Len) {
                    $this->Corrupt = true;
                    break;
                }
                $P += 8 + \unpack('V', $In, $P + 4)[1];
                continue;
            }
            if ($Magic !== self::MAGIC) {
                /** Whatever follows the last frame isn't ours to worry about. */
                if ($Frames === 0) {
                    $this->Corrupt = true;
                }
                break;
            }
            $Frames++;
            $P = $this->decodeFrame($In, $P + 4);
            if ($P < 0) {
                break;
            }
        }
        return $this->Out;
    }

    /**
     * Decode one frame (after its magic number).
     *
     * @param string $In The compressed data.
     * @param int $P Where the frame header begins.
     * @return int Where the next frame begins (or -1 when decoding mustn't continue).
     */
    private function decodeFrame(string $In, int $P): int
    {
        $Len = \strlen($In);
        if ($P >= $Len) {
            $this->Corrupt = true;
            return -1;
        }
        $Descriptor = \ord($In[$P++]);
        $FcsFlag = $Descriptor >> 6;
        $Single = ($Descriptor & 0x20) !== 0;
        $Checksum = ($Descriptor & 0x04) !== 0;
        $DictFlag = $Descriptor & 0x03;
        if (($Descriptor & 0x08) !== 0) {
            /** Reserved bit. */
            $this->Corrupt = true;
            return -1;
        }
        $Skip = ($Single ? 0 : 1) + [0, 1, 2, 4][$DictFlag] + ($FcsFlag === 0 ? ($Single ? 1 : 0) : [0, 2, 4, 8][$FcsFlag]);
        if ($P + $Skip > $Len) {
            $this->Corrupt = true;
            return -1;
        }
        $DictOffset = $P + ($Single ? 0 : 1);
        $DictSize = [0, 1, 2, 4][$DictFlag];
        $DictId = 0;
        for ($I = 0; $I < $DictSize; $I++) {
            $DictId |= \ord($In[$DictOffset + $I]) << (8 * $I);
        }
        $P += $Skip;
        if ($DictId !== 0) {
            /** No dictionaries here, so this frame can't be decoded. */
            $this->Dictionary = true;
            $this->Truncated = true;
            return -1;
        }

        /** Per-frame state. */
        $this->FrameStart = \strlen($this->Out);
        $this->Rep = [1, 4, 8];
        $this->HufSym = $this->HufNb = [];
        $this->HufMax = 0;
        $this->Tables = [null, null, null];

        /** Blocks. */
        do {
            if ($P + 3 > $Len) {
                $this->Corrupt = true;
                return -1;
            }
            $Header = \ord($In[$P]) | (\ord($In[$P + 1]) << 8) | (\ord($In[$P + 2]) << 16);
            $P += 3;
            $Last = ($Header & 1) === 1;
            $Type = ($Header >> 1) & 3;
            $Size = $Header >> 3;
            if ($Type === 0) {
                /** Raw. */
                $Piece = \substr($In, $P, $Size);
                if (!$this->append($Piece) || \strlen($Piece) < $Size) {
                    if (\strlen($Piece) < $Size && !$this->Stop) {
                        $this->Corrupt = true;
                    }
                    return -1;
                }
            } elseif ($Type === 1) {
                /** RLE. */
                if ($P >= $Len) {
                    $this->Corrupt = true;
                    return -1;
                }
                $Room = $this->MaxOut - \strlen($this->Out);
                if (!$this->append(\str_repeat($In[$P], \min($Size, \max(0, $Room) + 1)), $Size)) {
                    return -1;
                }
                $Size = 1;
            } elseif ($Type === 2) {
                /** Compressed. */
                if ($P + $Size > $Len) {
                    $this->Corrupt = true;
                    return -1;
                }
                if (!$this->decodeBlock($In, $P, $P + $Size)) {
                    return -1;
                }
            } else {
                $this->Corrupt = true;
                return -1;
            }
            $P += $Size;
            if ($this->timeUp()) {
                return -1;
            }
        } while (!$Last);
        return $P + ($Checksum ? 4 : 0);
    }

    /**
     * Appends decoded data to the output, subject to the size limit.
     *
     * @param string $Piece What to append.
     * @param int $Intended How much was meant to be appended, if more than $Piece (so that cutting it short is noticed).
     * @return bool False when the limit has been reached (decoding should stop).
     */
    private function append(string $Piece, int $Intended = -1): bool
    {
        $Room = $this->MaxOut - \strlen($this->Out);
        if ($Intended < 0) {
            $Intended = \strlen($Piece);
        }
        if ($Intended > $Room) {
            $this->Out .= \substr($Piece, 0, $Room);
            $this->Truncated = true;
            $this->Stop = true;
            return false;
        }
        $this->Out .= $Piece;
        return true;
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
     * Decode one compressed block.
     *
     * @param string $In The compressed data.
     * @param int $P Where the block's content begins.
     * @param int $End Where the block's content ends.
     * @return bool False when decoding mustn't continue.
     */
    private function decodeBlock(string $In, int $P, int $End): bool
    {
        $Lit = $this->readLiterals($In, $P, $End);
        if ($Lit === null || $P >= $End) {
            /** Either the literals are corrupt, or there's no sequences section (which every block needs). */
            $this->Corrupt = true;
            return false;
        }

        /** The number of sequences. */
        $B0 = \ord($In[$P++]);
        if ($B0 === 0) {
            return $this->append($Lit);
        }
        if ($B0 < 128) {
            $Count = $B0;
        } elseif ($B0 < 255) {
            if ($P >= $End) {
                $this->Corrupt = true;
                return false;
            }
            $Count = (($B0 - 128) << 8) + \ord($In[$P++]);
        } else {
            if ($P + 2 > $End) {
                $this->Corrupt = true;
                return false;
            }
            $Count = \ord($In[$P]) + (\ord($In[$P + 1]) << 8) + 0x7F00;
            $P += 2;
        }
        if ($P >= $End) {
            $this->Corrupt = true;
            return false;
        }

        /** How each table is to be obtained. */
        $Modes = \ord($In[$P++]);
        if (($Modes & 3) !== 0) {
            $this->Corrupt = true;
            return false;
        }
        $Specs = [[$Modes >> 6, 9, 35, self::DEFAULT_LL, 6], [($Modes >> 4) & 3, 8, 31, self::DEFAULT_OF, 5], [($Modes >> 2) & 3, 9, 52, self::DEFAULT_ML, 6]];
        $T = [];
        foreach ($Specs as $Index => $Spec) {
            [$Mode, $MaxAL, $MaxSym, $Default, $DefaultAL] = $Spec;
            if ($Mode === 0) {
                if (!isset(self::$Predefined[$Index])) {
                    self::$Predefined[$Index] = self::buildFse($Default, $DefaultAL);
                }
                $T[$Index] = self::$Predefined[$Index];
            } elseif ($Mode === 1) {
                if ($P >= $End || \ord($In[$P]) > $MaxSym) {
                    $this->Corrupt = true;
                    return false;
                }
                $T[$Index] = [[\ord($In[$P++])], [0], [0], 0];
            } elseif ($Mode === 2) {
                $Description = $this->readFseDescription($In, $P, $End, $MaxAL, $MaxSym);
                if ($Description === null) {
                    $this->Corrupt = true;
                    return false;
                }
                $Table = self::buildFse($Description[0], $Description[1]);
                if ($Table === null) {
                    $this->Corrupt = true;
                    return false;
                }
                $T[$Index] = $Table;
                $P += $Description[2];
            } else {
                if ($this->Tables[$Index] === null) {
                    $this->Corrupt = true;
                    return false;
                }
                $T[$Index] = $this->Tables[$Index];
            }
        }
        $this->Tables = $T;

        /** The sequences' bitstream. */
        if (!$this->initBack($In, $P, $End)) {
            $this->Corrupt = true;
            return false;
        }
        [$LlSym, $LlNb, $LlBase, $LlAL] = $T[0];
        [$OfSym, $OfNb, $OfBase, $OfAL] = $T[1];
        [$MlSym, $MlNb, $MlBase, $MlAL] = $T[2];
        $LlState = $this->bits($LlAL);
        $OfState = $this->bits($OfAL);
        $MlState = $this->bits($MlAL);
        if ($this->BOver) {
            $this->Corrupt = true;
            return false;
        }

        $LitPos = 0;
        $LitLen = \strlen($Lit);
        $Rep = $this->Rep;
        /** Taken out of the property while working, so that appending to it never needs to copy it. */
        $Out = $this->Out;
        $this->Out = '';
        $Start = $this->FrameStart;
        $Max = $this->MaxOut;
        $Fail = false;
        for ($I = 0; $I < $Count; $I++) {
            $OfCode = $OfSym[$OfState];
            $MlCode = $MlSym[$MlState];
            $LlCode = $LlSym[$LlState];
            $OfValue = (1 << $OfCode) + $this->bits($OfCode);
            $Ml = self::ML_BASE[$MlCode] + $this->bits(self::ML_BITS[$MlCode]);
            $Ll = self::LL_BASE[$LlCode] + $this->bits(self::LL_BITS[$LlCode]);
            if ($I + 1 < $Count) {
                $LlState = $LlBase[$LlState] + $this->bits($LlNb[$LlState]);
                $MlState = $MlBase[$MlState] + $this->bits($MlNb[$MlState]);
                $OfState = $OfBase[$OfState] + $this->bits($OfNb[$OfState]);
            }
            if ($this->BOver) {
                $Fail = true;
                break;
            }

            /** Work out the offset. */
            if ($OfValue > 3) {
                $Offset = $OfValue - 3;
                $Rep = [$Offset, $Rep[0], $Rep[1]];
            } else {
                $Index = $Ll === 0 ? $OfValue + 1 : $OfValue;
                if ($Index === 1) {
                    $Offset = $Rep[0];
                } elseif ($Index === 2) {
                    $Offset = $Rep[1];
                    $Rep = [$Offset, $Rep[0], $Rep[2]];
                } elseif ($Index === 3) {
                    $Offset = $Rep[2];
                    $Rep = [$Offset, $Rep[0], $Rep[1]];
                } else {
                    $Offset = $Rep[0] - 1;
                    $Rep = [$Offset, $Rep[0], $Rep[1]];
                }
            }

            /** The literals. */
            if ($Ll > 0) {
                if ($LitPos + $Ll > $LitLen) {
                    $Fail = true;
                    break;
                }
                $Out .= \substr($Lit, $LitPos, $Ll);
                $LitPos += $Ll;
            }

            /** The match. */
            $Have = \strlen($Out);
            if ($Offset < 1 || $Offset > $Have - $Start) {
                $Fail = true;
                break;
            }
            if ($Offset >= $Ml) {
                $Out .= \substr($Out, $Have - $Offset, $Ml);
            } else {
                $Out .= \substr(\str_repeat(\substr($Out, $Have - $Offset), \intdiv($Ml, $Offset) + 1), 0, $Ml);
            }

            /** Limits. */
            if (\strlen($Out) >= $Max) {
                break;
            }
            if (($I & 1023) === 1023 && $this->timeUp()) {
                break;
            }
        }
        $this->Rep = $Rep;
        $this->Out = $Out;
        if ($Fail) {
            $this->Corrupt = true;
            return false;
        }
        if (\strlen($Out) > $Max) {
            $this->Out = \substr($Out, 0, $Max);
            $this->Truncated = true;
            $this->Stop = true;
            return false;
        }
        if ($this->Stop || $I < $Count) {
            if (\strlen($Out) >= $Max) {
                $this->Truncated = true;
            }
            $this->Stop = true;
            return false;
        }

        /** Whatever literals are left follow the last sequence. */
        return $this->append($LitPos > 0 ? \substr($Lit, $LitPos) : $Lit);
    }

    /**
     * Reads the literals section of a block.
     *
     * @param string $In The compressed data.
     * @param int $P Where the section begins (moved to where it ends).
     * @param int $End Where the block ends.
     * @return string|null The block's literals, or null when the data is corrupt.
     */
    private function readLiterals(string $In, int &$P, int $End): ?string
    {
        if ($P >= $End) {
            return null;
        }
        $B0 = \ord($In[$P]);
        $Type = $B0 & 3;
        $Format = ($B0 >> 2) & 3;
        if ($Type < 2) {
            /** Raw or RLE. */
            if ($Format === 0 || $Format === 2) {
                $Size = $B0 >> 3;
                $HeaderLen = 1;
            } elseif ($Format === 1) {
                if ($P + 2 > $End) {
                    return null;
                }
                $Size = ($B0 >> 4) + (\ord($In[$P + 1]) << 4);
                $HeaderLen = 2;
            } else {
                if ($P + 3 > $End) {
                    return null;
                }
                $Size = ($B0 >> 4) + (\ord($In[$P + 1]) << 4) + (\ord($In[$P + 2]) << 12);
                $HeaderLen = 3;
            }
            $P += $HeaderLen;
            if ($Type === 0) {
                if ($P + $Size > $End) {
                    return null;
                }
                $Lit = \substr($In, $P, $Size);
                $P += $Size;
                return $Lit;
            }
            if ($P >= $End || $Size > 131072 * 2) {
                return null;
            }
            return \str_repeat($In[$P++], $Size);
        }

        /** Compressed or treeless (one Huffman tree, with one stream or four). */
        $Streams = $Format === 0 ? 1 : 4;
        $HeaderLen = $Format < 2 ? 3 : ($Format === 2 ? 4 : 5);
        if ($P + $HeaderLen > $End) {
            return null;
        }
        $Bits = $Format < 2 ? 10 : ($Format === 2 ? 14 : 18);
        $N = 0;
        for ($I = 0; $I < $HeaderLen; $I++) {
            $N |= \ord($In[$P + $I]) << (8 * $I);
        }
        $N >>= 4;
        $Regenerated = $N & ((1 << $Bits) - 1);
        $Compressed = ($N >> $Bits) & ((1 << $Bits) - 1);
        $P += $HeaderLen;
        if ($P + $Compressed > $End || $Regenerated > 131072 * 2) {
            return null;
        }
        $SectionEnd = $P + $Compressed;
        if ($Type === 2) {
            $Used = $this->readHuffmanTree($In, $P, $SectionEnd);
            if ($Used < 0) {
                return null;
            }
            $P += $Used;
        } elseif ($this->HufMax === 0) {
            return null;
        }
        if ($Streams === 1) {
            $Lit = $this->huffmanStream($In, $P, $SectionEnd, $Regenerated);
        } else {
            if ($P + 6 > $SectionEnd) {
                return null;
            }
            $S1 = \ord($In[$P]) | (\ord($In[$P + 1]) << 8);
            $S2 = \ord($In[$P + 2]) | (\ord($In[$P + 3]) << 8);
            $S3 = \ord($In[$P + 4]) | (\ord($In[$P + 5]) << 8);
            $P += 6;
            $S4 = $SectionEnd - $P - $S1 - $S2 - $S3;
            if ($S4 < 1) {
                return null;
            }
            $Each = \intdiv($Regenerated + 3, 4);
            $Last = $Regenerated - 3 * $Each;
            if ($Last < 0) {
                return null;
            }
            $Lit = '';
            foreach ([[$S1, $Each], [$S2, $Each], [$S3, $Each], [$S4, $Last]] as [$Size, $Count]) {
                $Part = $this->huffmanStream($In, $P, $P + $Size, $Count);
                if ($Part === null) {
                    return null;
                }
                $Lit .= $Part;
                $P += $Size;
            }
        }
        $P = $SectionEnd;
        return $Lit;
    }

    /**
     * Reads a Huffman tree description (and builds the table from it).
     *
     * @param string $In The compressed data.
     * @param int $P Where the description begins.
     * @param int $End Where the section ends.
     * @return int How many bytes the description takes (or -1 when it's corrupt).
     */
    private function readHuffmanTree(string $In, int $P, int $End): int
    {
        if ($P >= $End) {
            return -1;
        }
        $Header = \ord($In[$P++]);
        $Weights = [];
        if ($Header >= 128) {
            /** The weights are stored directly, four bits each. */
            $Count = $Header - 127;
            $Bytes = \intdiv($Count + 1, 2);
            if ($P + $Bytes > $End) {
                return -1;
            }
            for ($I = 0; $I < $Count; $I++) {
                $Byte = \ord($In[$P + ($I >> 1)]);
                $Weights[] = ($I & 1) ? ($Byte & 15) : ($Byte >> 4);
            }
            $Used = 1 + $Bytes;
        } else {
            /** The weights are FSE compressed. */
            if ($Header === 0 || $P + $Header > $End) {
                return -1;
            }
            $Used = 1 + $Header;
            $Stream = $P + $Header;
            $Description = $this->readFseDescription($In, $P, $Stream, 6, 12);
            if ($Description === null) {
                return -1;
            }
            $Table = self::buildFse($Description[0], $Description[1]);
            if ($Table === null || !$this->initBack($In, $P + $Description[2], $Stream)) {
                return -1;
            }
            [$Sym, $Nb, $Base, $AL] = $Table;
            $S1 = $this->bits($AL);
            $S2 = $this->bits($AL);
            while (\count($Weights) < 255) {
                $Weights[] = $Sym[$S1];
                $S1 = $Base[$S1] + $this->bits($Nb[$S1]);
                if ($this->BOver) {
                    $Weights[] = $Sym[$S2];
                    break;
                }
                $Weights[] = $Sym[$S2];
                $S2 = $Base[$S2] + $this->bits($Nb[$S2]);
                if ($this->BOver) {
                    $Weights[] = $Sym[$S1];
                    break;
                }
            }
            if (\count($Weights) > 255) {
                return -1;
            }
        }

        /** The last weight isn't stored (it's whatever makes the total a power of two). */
        $Sum = 0;
        foreach ($Weights as $Weight) {
            if ($Weight > 0) {
                $Sum += 1 << ($Weight - 1);
            }
        }
        if ($Sum === 0) {
            return -1;
        }
        $MaxBits = \strlen(\decbin($Sum));
        if ($MaxBits > 11) {
            return -1;
        }
        $Left = (1 << $MaxBits) - $Sum;
        if ($Left < 1 || ($Left & ($Left - 1)) !== 0) {
            return -1;
        }
        $Weights[] = \strlen(\decbin($Left));

        /** Build the table (symbols with the lowest weights take the lowest codes). */
        $Size = 1 << $MaxBits;
        $Starts = [];
        $Next = 0;
        $Counts = \array_count_values($Weights);
        for ($Weight = 1; $Weight <= $MaxBits; $Weight++) {
            $Starts[$Weight] = $Next;
            $Next += ($Counts[$Weight] ?? 0) << ($Weight - 1);
        }
        if ($Next !== $Size) {
            return -1;
        }
        $HufSym = [];
        $HufNb = [];
        foreach ($Weights as $Symbol => $Weight) {
            if ($Weight === 0) {
                continue;
            }
            $Run = 1 << ($Weight - 1);
            $At = $Starts[$Weight];
            $Starts[$Weight] += $Run;
            $Char = \chr($Symbol);
            $Bits = $MaxBits + 1 - $Weight;
            for ($I = 0; $I < $Run; $I++) {
                $HufSym[$At + $I] = $Char;
                $HufNb[$At + $I] = $Bits;
            }
        }
        $this->HufSym = $HufSym;
        $this->HufNb = $HufNb;
        $this->HufMax = $MaxBits;
        return $Used;
    }

    /**
     * Decodes one Huffman coded stream.
     *
     * @param string $In The compressed data.
     * @param int $Start Where the stream begins.
     * @param int $End Where the stream ends.
     * @param int $Count How many symbols to decode.
     * @return string|null The symbols, or null when the stream is corrupt.
     */
    private function huffmanStream(string $In, int $Start, int $End, int $Count): ?string
    {
        if ($End <= $Start || $End > \strlen($In)) {
            return $Count === 0 ? '' : null;
        }
        $Last = \ord($In[$End - 1]);
        if ($Last === 0) {
            return null;
        }
        $Height = \strlen(\decbin($Last)) - 1;
        $Acc = $Last & ((1 << $Height) - 1);
        $K = $Height;
        $P = $End - 2;
        $Max = $this->HufMax;
        $Mask = (1 << $Max) - 1;
        $Sym = $this->HufSym;
        $Nb = $this->HufNb;
        $Out = '';
        for ($I = 0; $I < $Count; $I++) {
            if ($K < $Max) {
                while ($K <= 48 && $P >= $Start) {
                    $Acc = ($Acc << 8) | \ord($In[$P--]);
                    $K += 8;
                }
            }
            $Index = $K >= $Max ? (($Acc >> ($K - $Max)) & $Mask) : (($Acc << ($Max - $K)) & $Mask);
            $Bits = $Nb[$Index];
            if ($Bits > $K) {
                return null;
            }
            $K -= $Bits;
            $Out .= $Sym[$Index];
        }
        return $Out;
    }

    /**
     * Reads an FSE table description.
     *
     * @param string $In The compressed data.
     * @param int $P Where the description begins.
     * @param int $End Where it must end by.
     * @param int $MaxAL The largest accuracy log allowed.
     * @param int $MaxSym The largest symbol allowed.
     * @return array|null The normalised counts, the accuracy log, and the number of bytes used (or null when it's corrupt).
     */
    private function readFseDescription(string $In, int $P, int $End, int $MaxAL, int $MaxSym): ?array
    {
        $Total = ($End - $P) * 8;
        if ($Total < 4) {
            return null;
        }
        $AL = self::forwardBits($In, $P, 0, 4) + 5;
        if ($AL > $MaxAL) {
            return null;
        }
        $Bit = 4;
        $Remaining = (1 << $AL) + 1;
        $Threshold = 1 << $AL;
        $NbBits = $AL + 1;
        $Norm = [];
        $Symbol = 0;
        while ($Remaining > 1) {
            if ($Symbol > $MaxSym || $Bit > $Total) {
                return null;
            }
            $Limit = (2 * $Threshold - 1) - $Remaining;
            $Value = self::forwardBits($In, $P, $Bit, $NbBits);
            if (($Value & ($Threshold - 1)) < $Limit) {
                $Count = $Value & ($Threshold - 1);
                $Bit += $NbBits - 1;
            } else {
                $Count = $Value & (2 * $Threshold - 1);
                if ($Count >= $Threshold) {
                    $Count -= $Limit;
                }
                $Bit += $NbBits;
            }
            $Count--;
            $Remaining -= $Count < 0 ? -$Count : $Count;
            $Norm[$Symbol++] = $Count;
            if ($Remaining < 1) {
                return null;
            }
            if ($Count === 0) {
                /** A symbol with no probability is followed by a count of how many more there are. */
                do {
                    $Repeat = self::forwardBits($In, $P, $Bit, 2);
                    $Bit += 2;
                    for ($I = 0; $I < $Repeat; $I++) {
                        $Norm[$Symbol++] = 0;
                    }
                    if ($Symbol > $MaxSym + 1 || $Bit > $Total) {
                        return null;
                    }
                } while ($Repeat === 3);
            }
            while ($Remaining < $Threshold) {
                $NbBits--;
                $Threshold >>= 1;
            }
        }
        if ($Remaining !== 1 || $Symbol > $MaxSym + 1 || $Bit > $Total) {
            return null;
        }
        return [$Norm, $AL, ($Bit + 7) >> 3];
    }

    /**
     * Reads bits (least significant first) from a stream which is read forwards.
     *
     * @param string $In The data.
     * @param int $P Where the stream begins.
     * @param int $Bit Which bit (counting from the start of the stream) to begin at.
     * @param int $N How many bits (up to 24).
     * @return int
     */
    private static function forwardBits(string $In, int $P, int $Bit, int $N): int
    {
        $Value = \unpack('V', \substr($In, $P + ($Bit >> 3), 4) . "\0\0\0\0")[1];
        return ($Value >> ($Bit & 7)) & ((1 << $N) - 1);
    }

    /**
     * Builds an FSE decoding table.
     *
     * @param array $Norm The normalised counts (-1 meaning "less than one").
     * @param int $AL The accuracy log.
     * @return array|null Symbols, number of bits, baselines, and accuracy log (or null when the counts aren't valid).
     */
    private static function buildFse(array $Norm, int $AL): ?array
    {
        $Size = 1 << $AL;
        $Sym = \array_fill(0, $Size, 0);
        $High = $Size - 1;
        $Next = [];
        foreach ($Norm as $Symbol => $Count) {
            if ($Count === -1) {
                $Sym[$High--] = $Symbol;
                $Next[$Symbol] = 1;
            } else {
                $Next[$Symbol] = $Count;
            }
        }
        $Pos = 0;
        $Step = ($Size >> 1) + ($Size >> 3) + 3;
        $Mask = $Size - 1;
        foreach ($Norm as $Symbol => $Count) {
            for ($I = 0; $I < $Count; $I++) {
                $Sym[$Pos] = $Symbol;
                do {
                    $Pos = ($Pos + $Step) & $Mask;
                } while ($Pos > $High);
            }
        }
        if ($Pos !== 0) {
            return null;
        }
        $Nb = [];
        $Base = [];
        for ($I = 0; $I < $Size; $I++) {
            $State = $Next[$Sym[$I]]++;
            $Bits = $AL - (\strlen(\decbin($State)) - 1);
            $Nb[$I] = $Bits;
            $Base[$I] = ($State << $Bits) - $Size;
        }
        return [$Sym, $Nb, $Base, $AL];
    }

    /**
     * Begins reading a stream backwards (from its end, where a marker bit says where the data begins).
     *
     * @param string $In The data.
     * @param int $Start Where the stream begins.
     * @param int $End Where the stream ends.
     * @return bool False when the stream isn't valid.
     */
    private function initBack(string $In, int $Start, int $End): bool
    {
        if ($End <= $Start || $End > \strlen($In)) {
            return false;
        }
        $Last = \ord($In[$End - 1]);
        if ($Last === 0) {
            return false;
        }
        $Height = \strlen(\decbin($Last)) - 1;
        $this->BS = $In;
        $this->BLo = $Start;
        $this->BP = $End - 2;
        $this->BK = $Height;
        $this->BAcc = $Last & ((1 << $Height) - 1);
        $this->BOver = false;
        return true;
    }

    /**
     * Reads bits from the stream which is being read backwards.
     *
     * @param int $N How many bits (up to 32).
     * @return int
     */
    private function bits(int $N): int
    {
        if ($N === 0) {
            return 0;
        }
        while ($this->BK <= 48 && $this->BP >= $this->BLo) {
            $this->BAcc = (($this->BAcc << 8) | \ord($this->BS[$this->BP--])) & 0xFFFFFFFFFFFFFF;
            $this->BK += 8;
        }
        $Mask = (1 << $N) - 1;
        if ($this->BK >= $N) {
            $this->BK -= $N;
            return ($this->BAcc >> $this->BK) & $Mask;
        }
        /** Asked for more than there is (the missing bits are zeros). */
        $this->BOver = true;
        $Value = ($this->BAcc << ($N - $this->BK)) & $Mask;
        $this->BK = 0;
        return $Value;
    }
}
