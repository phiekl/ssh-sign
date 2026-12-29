// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshtest

// A FIDO authenticator signed "hello\n" in the file namespace via ssh-keygen.

// SKTouched reports user presence without user verification.
const SKTouched = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAg/ToqAe
zSWAW8vSRhv5Bb4RI/2RJsSCQIgl/G9T7PaEwAAAAEc3NoOgAAAARmaWxlAAAAAAAAAAZz
aGE1MTIAAABnAAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAQJs+G1okDsoJer
quxzNgIYQcxIYrm3LSl1EXXKJNoAltnWNCeLTsnMPxZgqgbtN4UkhIwvzAK+0iVaTbiamp
IgoBAAAABQ==
-----END SSH SIGNATURE-----
`

// SKVerified reports both user presence and user verification.
const SKVerified = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgQYSR0Z
zcrro/7SvnX85lti6ndNRci/QTed2jeW6cEhgAAAAEc3NoOgAAAARmaWxlAAAAAAAAAAZz
aGE1MTIAAABnAAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAQHokh8iKa9Kg5e
Y5ATRFEmafGGcAIP73iEVG1oBpCOmXY2ydEexu0nKP89JJ8q2d93r9RhymmXMF+6+aFiGN
xAkFAAAADQ==
-----END SSH SIGNATURE-----
`

// SKNoTouch reports neither user presence nor user verification.
const SKNoTouch = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgpmYejd
7ko5xbwIosOgENDXPjnq+axQzsVO46e4Lc+ioAAAAEc3NoOgAAAARmaWxlAAAAAAAAAAZz
aGE1MTIAAABnAAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAQOMkSyJR9CZW0y
lYaFdVQDkTqNCL+CYkHdnUxTR4AIna0/VtEsIOMG7RZkmOaZzVCGFTB0SA6MvDG9B0q3Er
NQgAAAAADA==
-----END SSH SIGNATURE-----
`
