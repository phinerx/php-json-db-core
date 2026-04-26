<?php

namespace Core\Security;

final class DataSanitizer
{
    public static function validateAndSanitize(array $data, array $schema): array
    {
        $sanitized = [];
        foreach ($schema as $key => $type) {
            if (!isset($data[$key])) {
                throw new \InvalidArgumentException("Missing required field: $key");
            }

            $value = $data[$key];
            if (gettype($value) !== $type) {
                throw new \TypeError("Invalid type for $key. Expected $type.");
            }

            $sanitized[$key] = is_string($value) ? htmlspecialchars($value, ENT_QUOTES, 'UTF-8') : $value;
        }
        return $sanitized;
    }

    public static function securePath(string $input): string
    {
        $path = str_replace(['..', '/', '\\'], '', $input);
        return preg_replace('/[^a-zA-Z0-9_-]/', '', $path);
    }
}