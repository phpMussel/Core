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
 * This file: LZW decoder, for data made by the Unix "compress" utility (".Z" files) (last modified: 2026.12.01).
 */

namespace phpMussel\Core;

/**
 * A decoder for data made by the Unix "compress" utility (".Z" files; "tar.Z"
 * files are those with a tar archive inside), written in plain PHP.
 *
 * Written to be safe to use on hostile input: the size of the output is always
 * limited, decoding can be given a deadline, nothing declared by the data is used
 * to allocate anything, and corrupt data stops the decoding (returning whatever
 * had been decoded up to then) and never throws.
 *
 * When a limit stops decoding early, the "Truncated" property is set to true.
 * When the data is corrupt, the "Corrupt" property is set to true.
 *
 * @link https://en.wikipedia.org/wiki/Compress_(software)
 */
class LzwDecoder
{
    /** The magic number which begins the data. */
    public const SIGNATURE = "\x1F\x9D";

    /** The code which resets the dictionary (in "block mode"). */
    private const CLEAR = 256;

    /** @var bool True when decoding stopped early because of a limit. */
    public $Truncated = false;

    /** @var bool True when the data turned out to be corrupt. */
    public $Corrupt = false;

    /** @var int The most the output may reach. */
    private $MaxOut;

    /** @var float The time (as returned by microtime) by which decoding should stop (zero for no deadline). */
    private $Deadline;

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
     * Checks whether data begins like compress data would (the magic number, and
     * a header which makes sense).
     *
     * @param string $Data The data to check.
     * @return bool
     */
    public static function looksLikeCompress(string $Data): bool
    {
        if (\strlen($Data) < 4 || \substr($Data, 0, 2) !== self::SIGNATURE) {
            return false;
        }
        $Flags = \ord($Data[2]);
        $Bits = $Flags & 0x1F;
        return ($Flags & 0x60) === 0 && $Bits >= 9 && $Bits <= 16;
    }

    /**
     * Decodes data.
     *
     * @param string $In The compressed data (the whole file, with its header).
     * @return string The decoded data (empty if it wasn't compress data).
     */
    public function decode(string $In): string
    {
        if (!self::looksLikeCompress($In)) {
            $this->Corrupt = true;
            return '';
        }
        $Flags = \ord($In[2]);
        $MaxBits = $Flags & 0x1F;
        $Block = ($Flags & 0x80) !== 0;
        $MaxMaxCode = 1 << $MaxBits;
        $Len = \strlen($In);
        $TotalBits = ($Len - 3) * 8;

        /** The dictionary: each entry is a previous entry (or a byte) and a byte. */
        $Prefix = [];
        $Suffix = [];
        $Chars = [];
        for ($I = 0; $I < 256; $I++) {
            $Chars[$I] = \chr($I);
        }
        $Free = $Block ? 257 : 256;
        $NBits = 9;
        $InitialMax = 511;
        $MaxCode = $InitialMax;
        $Pos = 0;
        $Base = 0;
        $Old = -1;
        $First = '';
        $Out = '';
        $OutLen = 0;
        $Codes = 0;

        while ($Pos + $NBits <= $TotalBits) {
            if ($Free > $MaxCode) {
                /** The width grows, after skipping to the end of the group of codes (a group is eight codes, so it takes as many bytes as the codes have bits). */
                $Group = $NBits << 3;
                $Pos = $Base + (int)(\ceil(($Pos - $Base) / $Group)) * $Group;
                $Base = $Pos;
                $NBits++;
                $MaxCode = $NBits === $MaxBits ? $MaxMaxCode : (1 << $NBits) - 1;
                if ($Pos + $NBits > $TotalBits) {
                    break;
                }
            }
            $Byte = 3 + ($Pos >> 3);
            $Word = \ord($In[$Byte]) | (($Byte + 1 < $Len ? \ord($In[$Byte + 1]) : 0) << 8) | (($Byte + 2 < $Len ? \ord($In[$Byte + 2]) : 0) << 16);
            $Code = ($Word >> ($Pos & 7)) & ((1 << $NBits) - 1);
            $Pos += $NBits;

            if (($Codes++ & 4095) === 0 && $this->Deadline > 0.0 && \microtime(true) > $this->Deadline) {
                $this->Truncated = true;
                break;
            }

            if ($Block && $Code === self::CLEAR) {
                $Group = $NBits << 3;
                $Pos = $Base + (int)(\ceil(($Pos - $Base) / $Group)) * $Group;
                $Base = $Pos;
                $Free = 257;
                $NBits = 9;
                $MaxCode = $InitialMax;
                $Old = -1;
                continue;
            }

            if ($Old === -1) {
                if ($Code > 255) {
                    $this->Corrupt = true;
                    break;
                }
                $Piece = $Chars[$Code];
                $First = $Piece;
            } else {
                if ($Code > $Free) {
                    $this->Corrupt = true;
                    break;
                }

                /** Work out the string for the code (the code being the next free one means "the previous string, then its own first byte"). */
                $Walk = $Code === $Free ? $Old : $Code;
                $Reverse = '';
                while ($Walk > 255) {
                    $Reverse .= $Chars[$Suffix[$Walk]];
                    $Walk = $Prefix[$Walk];
                }
                $Piece = $Chars[$Walk] . \strrev($Reverse);
                $Head = $Chars[$Walk];
                if ($Code === $Free) {
                    $Piece .= $Head;
                }
                if ($Free < $MaxMaxCode) {
                    $Prefix[$Free] = $Old;
                    $Suffix[$Free] = \ord($Head);
                    $Free++;
                }
            }
            $Old = $Code;
            $Out .= $Piece;
            $OutLen += \strlen($Piece);
            if ($OutLen >= $this->MaxOut) {
                $this->Truncated = true;
                $Out = \substr($Out, 0, $this->MaxOut);
                break;
            }
        }
        return $Out;
    }
}
