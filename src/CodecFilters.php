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
 * This file: Reversible filters used alongside compression (last modified: 2026.11.29).
 */

namespace phpMussel\Core;

/**
 * Reverses the filters that archive formats (7z, xz) apply to data before
 * compressing it: the "branch/call/jump" (BCJ) filters, which turn the relative
 * addresses in machine code into absolute addresses (because those compress
 * better), and the delta filter.
 *
 * Each method takes the filtered data (all of it at once, starting from
 * offset zero) and returns the original data.
 *
 * @link https://tukaani.org/xz/xz-file-format.txt
 */
class CodecFilters
{
    /**
     * Reverses the delta filter.
     *
     * @param string $In The filtered data.
     * @param int $Distance The distance (1 to 256).
     * @return string The original data.
     */
    public static function delta(string $In, int $Distance): string
    {
        $Len = \strlen($In);
        if ($Distance < 1 || $Distance > 256 || $Len <= $Distance) {
            return $In;
        }
        $Out = \substr($In, 0, $Distance);
        for ($I = $Distance; $I < $Len; $I++) {
            $Out .= \chr((\ord($In[$I]) + \ord($Out[$I - $Distance])) & 0xFF);
        }
        return $Out;
    }

    /**
     * Reverses the x86 BCJ filter.
     *
     * @param string $In The filtered data.
     * @return string The original data.
     */
    public static function x86(string $In): string
    {
        $Size = \strlen($In);
        if ($Size <= 4) {
            return $In;
        }
        $Allowed = [true, true, true, false, true, false, false, false];
        $BitNum = [0, 1, 2, 2, 3, 3, 3, 3];
        $PrevPos = -1;
        $PrevMask = 0;
        $Limit = $Size - 4;
        for ($I = 0; $I < $Limit; $I++) {
            $I += \strcspn($In, "\xE8\xE9", $I, $Limit - $I);
            if ($I >= $Limit) {
                break;
            }
            $B = \ord($In[$I]);
            $Gap = $I - $PrevPos;
            if ($Gap > 3) {
                $PrevMask = 0;
            } else {
                $PrevMask = ($PrevMask << ($Gap - 1)) & 7;
                if ($PrevMask !== 0) {
                    $B = \ord($In[$I + 4 - $BitNum[$PrevMask]]);
                    if (!$Allowed[$PrevMask] || $B === 0x00 || $B === 0xFF) {
                        $PrevPos = $I;
                        $PrevMask = (($PrevMask << 1) & 7) | 1;
                        continue;
                    }
                }
            }
            $PrevPos = $I;
            $B = \ord($In[$I + 4]);
            if ($B === 0x00 || $B === 0xFF) {
                $Src = \ord($In[$I + 1]) | (\ord($In[$I + 2]) << 8) | (\ord($In[$I + 3]) << 16) | ($B << 24);
                while (true) {
                    $Dest = ($Src - ($I + 5)) & 0xFFFFFFFF;
                    if ($PrevMask === 0) {
                        break;
                    }
                    $J = $BitNum[$PrevMask] * 8;
                    $B = ($Dest >> (24 - $J)) & 0xFF;
                    if ($B !== 0x00 && $B !== 0xFF) {
                        break;
                    }
                    $Src = $Dest ^ ((1 << (32 - $J)) - 1);
                }
                $Dest &= 0x01FFFFFF;
                $Dest |= (0 - ($Dest & 0x01000000)) & 0xFFFFFFFF;
                $In[$I + 1] = \chr($Dest & 0xFF);
                $In[$I + 2] = \chr(($Dest >> 8) & 0xFF);
                $In[$I + 3] = \chr(($Dest >> 16) & 0xFF);
                $In[$I + 4] = \chr(($Dest >> 24) & 0xFF);
                $I += 4;
            } else {
                $PrevMask = (($PrevMask << 1) & 7) | 1;
            }
        }
        return $In;
    }

    /**
     * Reverses the 32-bit ARM BCJ filter.
     *
     * @param string $In The filtered data.
     * @return string The original data.
     */
    public static function arm(string $In): string
    {
        $Limit = \strlen($In) - 4;
        for ($I = 0; $I <= $Limit; $I += 4) {
            if ($In[$I + 3] !== "\xEB") {
                continue;
            }
            $Src = \ord($In[$I]) | (\ord($In[$I + 1]) << 8) | (\ord($In[$I + 2]) << 16);
            $Dest = ((($Src << 2) - ($I + 8)) >> 2) & 0xFFFFFF;
            $In[$I] = \chr($Dest & 0xFF);
            $In[$I + 1] = \chr(($Dest >> 8) & 0xFF);
            $In[$I + 2] = \chr(($Dest >> 16) & 0xFF);
        }
        return $In;
    }

    /**
     * Reverses the ARM Thumb BCJ filter.
     *
     * @param string $In The filtered data.
     * @return string The original data.
     */
    public static function armThumb(string $In): string
    {
        $Limit = \strlen($In) - 4;
        for ($I = 0; $I <= $Limit; $I += 2) {
            if ((\ord($In[$I + 1]) & 0xF8) !== 0xF0 || (\ord($In[$I + 3]) & 0xF8) !== 0xF8) {
                continue;
            }
            $Src = ((\ord($In[$I + 1]) & 7) << 19) | (\ord($In[$I]) << 11) | ((\ord($In[$I + 3]) & 7) << 8) | \ord($In[$I + 2]);
            $Dest = ((($Src << 1) - ($I + 4)) >> 1) & 0x3FFFFF;
            $In[$I + 1] = \chr(0xF0 | (($Dest >> 19) & 7));
            $In[$I] = \chr(($Dest >> 11) & 0xFF);
            $In[$I + 3] = \chr(0xF8 | (($Dest >> 8) & 7));
            $In[$I + 2] = \chr($Dest & 0xFF);
            $I += 2;
        }
        return $In;
    }

    /**
     * Reverses the PowerPC BCJ filter.
     *
     * @param string $In The filtered data.
     * @return string The original data.
     */
    public static function powerPc(string $In): string
    {
        $Limit = \strlen($In) - 4;
        for ($I = 0; $I <= $Limit; $I += 4) {
            if ((\ord($In[$I]) >> 2) !== 0x12 || (\ord($In[$I + 3]) & 3) !== 1) {
                continue;
            }
            $Src = ((\ord($In[$I]) & 3) << 24) | (\ord($In[$I + 1]) << 16) | (\ord($In[$I + 2]) << 8) | (\ord($In[$I + 3]) & 0xFC);
            $Dest = ($Src - $I) & 0xFFFFFFFF;
            $In[$I] = \chr(0x48 | (($Dest >> 24) & 3));
            $In[$I + 1] = \chr(($Dest >> 16) & 0xFF);
            $In[$I + 2] = \chr(($Dest >> 8) & 0xFF);
            $In[$I + 3] = \chr((\ord($In[$I + 3]) & 3) | ($Dest & 0xFC));
        }
        return $In;
    }

    /**
     * Reverses the SPARC BCJ filter.
     *
     * @param string $In The filtered data.
     * @return string The original data.
     */
    public static function sparc(string $In): string
    {
        $Limit = \strlen($In) - 4;
        for ($I = 0; $I <= $Limit; $I += 4) {
            $A = \ord($In[$I]);
            $B = \ord($In[$I + 1]);
            if (!(($A === 0x40 && ($B & 0xC0) === 0) || ($A === 0x7F && ($B & 0xC0) === 0xC0))) {
                continue;
            }
            $Src = ($A << 24) | ($B << 16) | (\ord($In[$I + 2]) << 8) | \ord($In[$I + 3]);
            $Dest = ((($Src << 2) & 0xFFFFFFFF) - $I) & 0xFFFFFFFF;
            $Dest >>= 2;
            $Dest = (((0 - (($Dest >> 22) & 1)) << 22) & 0x3FFFFFFF) | ($Dest & 0x3FFFFF) | 0x40000000;
            $In[$I] = \chr(($Dest >> 24) & 0xFF);
            $In[$I + 1] = \chr(($Dest >> 16) & 0xFF);
            $In[$I + 2] = \chr(($Dest >> 8) & 0xFF);
            $In[$I + 3] = \chr($Dest & 0xFF);
        }
        return $In;
    }

    /**
     * Reverses the ARM64 BCJ filter.
     *
     * @param string $In The filtered data.
     * @return string The original data.
     */
    public static function arm64(string $In): string
    {
        $Limit = \strlen($In) - 4;
        for ($I = 0; $I <= $Limit; $I += 4) {
            $Instr = \unpack('V', $In, $I)[1];
            if (($Instr >> 26) === 0x25) {
                $Dest = ($Instr - ($I >> 2)) & 0x03FFFFFF;
                $Instr = 0x94000000 | $Dest;
            } elseif (($Instr & 0x9F000000) === 0x90000000) {
                $Src = (($Instr >> 29) & 3) | (($Instr >> 3) & 0x001FFFFC);
                if ((($Src + 0x00020000) & 0x001C0000) !== 0) {
                    continue;
                }
                $Dest = ($Src - ($I >> 12)) & 0xFFFFFFFF;
                $Instr &= 0x9000001F;
                $Instr |= ($Dest & 3) << 29;
                $Instr |= ($Dest & 0x0003FFFC) << 3;
                $Instr |= (0 - ($Dest & 0x00020000)) & 0x00E00000;
            } else {
                continue;
            }
            $In[$I] = \chr($Instr & 0xFF);
            $In[$I + 1] = \chr(($Instr >> 8) & 0xFF);
            $In[$I + 2] = \chr(($Instr >> 16) & 0xFF);
            $In[$I + 3] = \chr(($Instr >> 24) & 0xFF);
        }
        return $In;
    }
}
