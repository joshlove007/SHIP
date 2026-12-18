using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Ship.Channel;
using Ship.Core.Naming;

namespace Ship.Core.Registration;

public sealed record RegionOption(string Code, string Name);

/// <param name="NumericCode">ISO 3166 numeric code, stored in <c>countryCode</c> so ADUC shows the country.</param>
public sealed record CountryOption(string Code, string Name, int NumericCode);

/// <summary>
/// The new-user registration form: its choices and rules. The portal uses them to show errors as people type; the broker
/// enforces the same rules again, because nothing the portal sends is trusted. The password isn't checked here: the
/// domain's policy decides (see <c>PasswordRules</c> for the live checklist).
/// </summary>
public static partial class RegistrationForm
{
    public const int MaxNameLength = 40;
    public const int MaxInitialsLetters = 3;
    public const int MaxEmailLength = 254;
    public const int MaxPhoneLength = 25;
    public const int MaxStreetAddressLength = 200;
    public const int MaxCityLength = 128;

    /// <summary>The display name is also the account's <c>cn</c>, which AD limits to 64 characters; leave room for " 99".</summary>
    public const int MaxDisplayNameLength = 60;

    public static IReadOnlyList<RegionOption> States { get; } =
    [
        new("AL", "Alabama"), new("AK", "Alaska"), new("AZ", "Arizona"), new("AR", "Arkansas"), new("CA", "California"),
        new("CO", "Colorado"), new("CT", "Connecticut"), new("DE", "Delaware"), new("DC", "District of Columbia"),
        new("FL", "Florida"), new("GA", "Georgia"), new("HI", "Hawaii"), new("ID", "Idaho"), new("IL", "Illinois"),
        new("IN", "Indiana"), new("IA", "Iowa"), new("KS", "Kansas"), new("KY", "Kentucky"), new("LA", "Louisiana"),
        new("ME", "Maine"), new("MD", "Maryland"), new("MA", "Massachusetts"), new("MI", "Michigan"), new("MN", "Minnesota"),
        new("MS", "Mississippi"), new("MO", "Missouri"), new("MT", "Montana"), new("NE", "Nebraska"), new("NV", "Nevada"),
        new("NH", "New Hampshire"), new("NJ", "New Jersey"), new("NM", "New Mexico"), new("NY", "New York"),
        new("NC", "North Carolina"), new("ND", "North Dakota"), new("OH", "Ohio"), new("OK", "Oklahoma"), new("OR", "Oregon"),
        new("PA", "Pennsylvania"), new("RI", "Rhode Island"), new("SC", "South Carolina"), new("SD", "South Dakota"),
        new("TN", "Tennessee"), new("TX", "Texas"), new("UT", "Utah"), new("VT", "Vermont"), new("VA", "Virginia"),
        new("WA", "Washington"), new("WV", "West Virginia"), new("WI", "Wisconsin"), new("WY", "Wyoming"),
    ];

    public static IReadOnlyList<RegionOption> Provinces { get; } =
    [
        new("AB", "Alberta"), new("BC", "British Columbia"), new("MB", "Manitoba"), new("NB", "New Brunswick"),
        new("NL", "Newfoundland and Labrador"), new("NT", "Northwest Territories"), new("NS", "Nova Scotia"), new("NU", "Nunavut"),
        new("ON", "Ontario"), new("PE", "Prince Edward Island"), new("QC", "Quebec"), new("SK", "Saskatchewan"), new("YT", "Yukon"),
    ];

    /// <summary>The states, provinces or territories offered for a country (empty for an unknown one).</summary>
    public static IReadOnlyList<RegionOption> RegionsFor(string? country) => FindCountry(country)?.Code switch
    {
        "US" => States,
        "CA" => Provinces,
        _ => [],
    };

    public static IReadOnlyList<CountryOption> Countries { get; } =
    [
        new("CA", "Canada", 124),
        new("US", "United States", 840),
    ];

    /// <summary>The form's labels, used to name fields in error messages.</summary>
    public static IReadOnlyDictionary<string, string> Labels { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [nameof(RegistrationRequest.GivenName)] = "First name",
        [nameof(RegistrationRequest.Initials)] = "Middle initial",
        [nameof(RegistrationRequest.Surname)] = "Last name",
        [nameof(RegistrationRequest.RecoveryEmail)] = "Recovery email",
        [nameof(RegistrationRequest.MobilePhone)] = "Mobile phone",
        [nameof(RegistrationRequest.StreetAddress)] = "Street address",
        [nameof(RegistrationRequest.City)] = "City",
        [nameof(RegistrationRequest.State)] = "State / province",
        [nameof(RegistrationRequest.PostalCode)] = "ZIP / postal code",
        [nameof(RegistrationRequest.Country)] = "Country / region",
    };

    public static CountryOption? FindCountry(string? code) =>
        Countries.FirstOrDefault(country => string.Equals(country.Code, code?.Trim(), StringComparison.OrdinalIgnoreCase));

    public static string? ValidateGivenName(string? value) => ValidateName(value, "first name");

    public static string? ValidateSurname(string? value) => ValidateName(value, "last name");

    public static string? ValidateInitials(string? value)
    {
        var letters = CleanInitials(value);
        return letters.Length == 0 || (letters.Length <= MaxInitialsLetters && letters.All(char.IsLetter))
            ? null
            : $"Use up to {MaxInitialsLetters} letters, for example M.";
    }

    public static string? ValidateRecoveryEmail(string? value, string? upnSuffix)
    {
        var email = value?.Trim() ?? string.Empty;
        if (email.Length == 0)
        {
            return "Enter an email address for password resets.";
        }

        var at = email.LastIndexOf('@');
        if (email.Length > MaxEmailLength || at is < 1 or > 64 || !EmailPattern().IsMatch(email) ||
            email.StartsWith('.') || email[..at].EndsWith('.') || email.Contains("..", StringComparison.Ordinal))
        {
            return "Enter a valid email address, like name@example.com.";
        }

        var suffix = upnSuffix?.Trim().TrimStart('@');
        return !string.IsNullOrEmpty(suffix) && string.Equals(email[(at + 1)..], suffix, StringComparison.OrdinalIgnoreCase)
            ? $"Use a personal address, not an @{suffix.ToLowerInvariant()} one: you'll need it when you can't sign in."
            : null;
    }

    public static string? ValidateMobilePhone(string? value)
    {
        var phone = Collapse(value);
        if (phone.Length == 0)
        {
            return "Enter your mobile phone number.";
        }

        var digits = phone.Count(char.IsAsciiDigit);
        return phone.Length > MaxPhoneLength || digits is < 10 or > 15 || phone.LastIndexOf('+') > 0 ||
               phone.Any(c => !char.IsAsciiDigit(c) && c is not ('+' or '-' or '(' or ')' or '.' or ' '))
            ? "Enter a phone number with area code, like (555) 123-4567 or +1 555 123 4567."
            : null;
    }

    public static string? ValidateStreetAddress(string? value)
    {
        var street = Collapse(value);
        if (street.Length == 0)
        {
            return "Enter your street address.";
        }

        return street.Length > MaxStreetAddressLength || !street.Any(char.IsLetterOrDigit) ||
               street.Any(c => !IsLetterOrMark(c) && !char.IsAsciiDigit(c) && c is not (' ' or '.' or ',' or '\'' or '’' or '#' or '-' or '/' or '&' or '(' or ')'))
            ? "Use letters, numbers and ordinary punctuation, like 123 Pine St Apt 4."
            : null;
    }

    public static string? ValidateCity(string? value)
    {
        var city = Collapse(value);
        if (city.Length == 0)
        {
            return "Enter your city.";
        }

        return city.Length > MaxCityLength || !IsLetterOrMark(city[0]) || city.Any(c => !IsLetterOrMark(c) && c is not (' ' or '.' or '\'' or '’' or '-'))
            ? "Use letters, spaces, apostrophes, periods and hyphens."
            : null;
    }

    /// <summary>The state must belong to the chosen country, so a Canadian address can't end up with a US state.</summary>
    public static string? ValidateState(string? value, string? country) =>
        RegionsFor(country).Any(region => string.Equals(region.Code, value?.Trim(), StringComparison.OrdinalIgnoreCase))
            ? null
            : FindCountry(country)?.Code == "CA" ? "Choose your province or territory." : "Choose your state.";

    public static string? ValidateCountry(string? value) => FindCountry(value) is null ? "Choose your country." : null;

    public static string? ValidatePostalCode(string? value, string? country)
    {
        var code = Collapse(value);
        if (code.Length == 0)
        {
            return "Enter your ZIP or postal code.";
        }

        return FindCountry(country)?.Code switch
        {
            "US" => UsZipPattern().IsMatch(code) ? null : "Enter a 5-digit ZIP code, like 12345 or 12345-6789.",
            "CA" => CanadianPostalCodePattern().IsMatch(code) ? null : "Enter a postal code like K1A 0B1.",
            _ => code.Length <= 10 && code.All(c => char.IsAsciiLetterOrDigit(c) || c is ' ' or '-') ? null : "Enter a valid ZIP or postal code.",
        };
    }

    /// <summary>Checks every field; returns field name → message, empty when the form is valid.</summary>
    /// <param name="upnSuffix">The domain new accounts get, so the recovery address can't be one of them.</param>
    public static IReadOnlyDictionary<string, string> Validate(RegistrationRequest request, string upnSuffix)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = new Dictionary<string, string>(StringComparer.Ordinal);
        void Check(string field, string? error)
        {
            if (error is not null)
            {
                errors[field] = error;
            }
        }

        Check(nameof(request.GivenName), ValidateGivenName(request.GivenName));
        Check(nameof(request.Initials), ValidateInitials(request.Initials));
        Check(nameof(request.Surname), ValidateSurname(request.Surname));
        Check(nameof(request.RecoveryEmail), ValidateRecoveryEmail(request.RecoveryEmail, upnSuffix));
        Check(nameof(request.MobilePhone), ValidateMobilePhone(request.MobilePhone));
        Check(nameof(request.StreetAddress), ValidateStreetAddress(request.StreetAddress));
        Check(nameof(request.City), ValidateCity(request.City));
        Check(nameof(request.State), ValidateState(request.State, request.Country));
        Check(nameof(request.PostalCode), ValidatePostalCode(request.PostalCode, request.Country));
        Check(nameof(request.Country), ValidateCountry(request.Country));

        if (errors.Count == 0 &&
            new AccountNameGenerator(upnSuffix).Generate(request.GivenName, request.Initials, request.Surname).DisplayName.Length > MaxDisplayNameLength)
        {
            errors[nameof(request.Surname)] = $"Your full name can be at most {MaxDisplayNameLength} characters.";
        }

        return errors;
    }

    /// <summary>Tidies a request the way it's stored: trimmed, single spaces, codes in uppercase. Validate the result.</summary>
    public static RegistrationRequest Normalize(RegistrationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var country = Collapse(request.Country).ToUpperInvariant();
        var postalCode = Collapse(request.PostalCode).ToUpperInvariant();
        if (country == "CA" && CanadianPostalCodePattern().IsMatch(postalCode))
        {
            postalCode = $"{postalCode[..3]} {postalCode[^3..]}";
        }

        var initials = CleanInitials(request.Initials).ToUpperInvariant();
        return request with
        {
            GivenName = Collapse(request.GivenName),
            Initials = initials.Length == 0 ? null : initials,
            Surname = Collapse(request.Surname),
            RecoveryEmail = request.RecoveryEmail?.Trim() ?? string.Empty,
            MobilePhone = Collapse(request.MobilePhone),
            StreetAddress = Collapse(request.StreetAddress),
            City = Collapse(request.City),
            State = Collapse(request.State).ToUpperInvariant(),
            PostalCode = postalCode,
            Country = country,
        };
    }

    private static string? ValidateName(string? value, string what)
    {
        var name = Collapse(value);
        if (name.Length == 0)
        {
            return $"Enter your {what}.";
        }

        if (name.Length > MaxNameLength)
        {
            return $"Your {what} can be at most {MaxNameLength} characters.";
        }

        if (!IsLetterOrMark(name[0]) || name.Any(c => !IsLetterOrMark(c) && c is not (' ' or '\'' or '’' or '-' or '.')))
        {
            return "Use letters, spaces, apostrophes, periods and hyphens.";
        }

        return HasLoginLetters(name) ? null : "Your name needs at least one letter from A to Z (accents are fine) to make a username.";
    }

    /// <summary>Whether the name has a letter that survives the login folding in <see cref="AccountNameGenerator"/>.</summary>
    private static bool HasLoginLetters(string name) => name.Normalize(NormalizationForm.FormD).Any(char.IsAsciiLetter);

    private static bool IsLetterOrMark(char c) =>
        char.IsLetter(c) || CharUnicodeInfo.GetUnicodeCategory(c) is UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark;

    private static string CleanInitials(string? value) => new([.. (value ?? string.Empty).Where(c => !char.IsWhiteSpace(c) && c != '.')]);

    /// <summary>Trims and turns every run of whitespace (tabs, newlines, ...) into one space.</summary>
    private static string Collapse(string? value) =>
        string.Join(' ', (value ?? string.Empty).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    [GeneratedRegex(@"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$", RegexOptions.CultureInvariant)]
    private static partial Regex EmailPattern();

    [GeneratedRegex("^[0-9]{5}(-[0-9]{4})?$", RegexOptions.CultureInvariant)]
    private static partial Regex UsZipPattern();

    [GeneratedRegex("^[A-Za-z][0-9][A-Za-z][ -]?[0-9][A-Za-z][0-9]$", RegexOptions.CultureInvariant)]
    private static partial Regex CanadianPostalCodePattern();
}
